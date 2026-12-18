"""The family security test kit (contract §17).

Reusable helpers so every implementing product asserts the *same*
security properties: contract cases (the checklist), token forging for
negative tests, cookie-flag assertions, and a batteries-included test
app over an in-memory database.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import jwt
from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from nx_auth.config import AuthConfig
from nx_auth.cookies import cookie_names
from nx_auth.install import install
from nx_auth.instance import InstanceMode
from nx_auth.keys import KeyRing
from nx_auth.oauth import TokenResponse
from nx_auth.sqlalchemy_stores import (
    SqlAuditSink,
    SqlInstanceStore,
    SqlProfileStore,
    SqlSessionStore,
    SqlUserStore,
    create_all,
)
from nx_auth.stepup import StepUpMode, StepUpProofStore, StepUpVerifier
from nx_auth.tokens import ALGORITHM

CONTRACT_CASES: tuple[str, ...] = (
    "1 forged/wrong-secret/kind-mismatch tokens rejected",
    "2 expired access => 401; refresh path recovers",
    "3 refresh rotation; replay of rotated token => family revoked + ver bump",
    "4 lockout: N failures => 423, unlocks after window",
    "5 cookie flags exact; CSRF enforced on cookie-authenticated POSTs; WS Origin checked",
    "6 instance mode: authenticated DB + desktop launch => login required; env/CLI flip "
    "cannot disable auth; unknown auth_mode => fail-closed; exchange endpoint absent "
    "unless open desktop; local-boot token on authenticated instance => 401; "
    "authenticated -> open refused while other users exist and without the current "
    "password",
    "7 admin guard: non-admin => 403; last-admin rails hold",
    "8 profile binding: cross-user X-Profile-Id => 403; absent => 400 (server); "
    "profile-independent endpoints exempt; Default profile auto-provisioned",
    "9 is_active=false => 401 everywhere; deletion cascades fully",
    "10 login error generic; no user enumeration (dummy-hash timing)",
    "11 demo principal on non-demo instance => 401; demo seeder refuses non-demo targets",
    "12 key separation: refresh token verifies under SESSION_KEY => rejected; "
    "DATA_KEY decrypts no JWTs",
    "13 boot guards: production refuses partial/weak/duplicate key pins and "
    "non-Fernet DATA_KEY material; DEBUG/DEMO_MODE refuse production boot; "
    "unpinned keys fatal on server, generated 0600 auth_keys.json on desktop",
    "14 knob map: every §16 tunable reachable from .env and OS env (OS env "
    "wins); unprefixed names inert; .env walk-up disabled in production",
    "15 password-confirming actions (admin/instance, me password change, "
    "account delete) share login's lockout counter and the auth rate limit",
    "16 init (§4.4): open on a server entrypoint is never legal — seeded => "
    "authenticated with the loud warning; a stored open row is coerced to "
    "authenticated at boot with the same warning + an audit event; desktop keeps open",
    "17 init (§4): unknown AUTH_MODE env => seeded authenticated with a loud "
    "warning on both entrypoints",
    "18 init (§13): demo_mode is written explicitly at init either way — never "
    "left unset",
    "19 rate limits (R1-R8): burst above a bucket ceiling => 429 + Retry-After "
    "(window resets); ceiling 0 disables the bucket; bucket windows are "
    "independent; keyed limiters (per-user/per-integration/per-account) hold "
    "across processes on the Redis counter; per-IP identity is the rightmost "
    "trusted proxy hop (spoofed X-Forwarded-For ignored at "
    "TRUSTED_PROXY_COUNT=0); a failed counter backend degrades open "
    "(requests proceed, limiter logs)",
    "20 security headers (H1/H3): every response — SPA static mounts included "
    "— carries nosniff, X-Frame-Options: DENY, frame-ancestors 'none', "
    "Referrer-Policy (nx_auth.headers policy object; per-product CSP choice)",
    "21 CSP split (H2): web responses serve script-src 'self'; 'unsafe-eval' "
    "appears only for a response carrying the valid server-set HttpOnly "
    "desktop_csp marker cookie bound to the live boot; a stale or absent "
    "marker keeps the strict web CSP",
    "22 rate-limit knobs (D5): every <P>_RATELIMIT_* ceiling is reachable "
    "from both the .env file and the OS environment (OS env wins per key); "
    "ceilings resolve per request, never frozen at mount time",
    "23 route classes (ADR-0088): closed session/machine/management/public/"
    "bootstrap classifier loaded from the vendored canonical file; exact > "
    "longest prefix > mount > catch-all; normalization 400; mixed 403; "
    "unclassified fail-closed; machine/management mixed credential rules",
    "24 shell bootstrap (ADR-0088): cookie-based shell gate with one-time "
    "process-memory code (TTL/single-use/boot-bound), no ?shell=/X-Shell-Token; "
    "exchange loopback/Host/JSON/Origin/cookie precedence matrix; refresh "
    "configured-origin carve-out (no JSON body, access cookie ignored); "
    "desktop exchange 404-before-cookie-check vs open-403; login/refresh arm "
    "and logout clear",
)

#: Which kit test modules prove each `CONTRACT_CASES` row (§18). Kit-side
#: (never test-local) and bidirectionally enforced by
#: `tests/test_contract_checklist.py`: a row without proving modules, a
#: module that no longer exists, or a `contract`-marked test module that
#: proves no row all fail the suite loudly — the checklist a product
#: copies can never drift from the tests that pin it. Module names are
#: bare (resolved under the consumer's `tests/` directory).
CONTRACT_CASE_TESTS: dict[str, tuple[str, ...]] = {
    "1": ("test_tokens_and_keys",),
    "2": ("test_tokens_and_keys", "test_auth_flow"),
    "3": ("test_auth_flow", "test_session_store"),
    "4": ("test_auth_flow", "test_units"),
    "5": ("test_cookies_csrf",),
    "6": ("test_instance_modes", "test_user_management", "test_shell_gate"),
    "7": ("test_user_management", "test_auth_flow"),
    "8": ("test_auth_flow", "test_instance_modes"),
    "9": ("test_auth_flow", "test_user_management"),
    "10": ("test_auth_flow", "test_units"),
    "11": ("test_instance_modes",),
    "12": ("test_tokens_and_keys",),
    "13": ("test_boot_guards",),
    "14": ("test_knob_map",),
    "15": ("test_password_confirmation_guard",),
    "16": ("test_instance_modes",),
    "17": ("test_instance_modes",),
    "18": ("test_instance_modes",),
    "19": ("test_ratelimit_general",),
    "20": ("test_headers",),
    "21": ("test_headers",),
    "22": ("test_ratelimit_general", "test_knob_map"),
    "23": ("test_route_classes", "test_enforcement"),
    "24": (
        "test_shell_bootstrap",
        "test_shell_gate",
        "test_headers",
        "test_cookies_csrf",
        "test_instance_modes",
        "test_auth_flow",
    ),
}


def make_test_keyring() -> KeyRing:
    """Fixed, distinct, ≥256-bit test keys — never the real ones."""
    return KeyRing(
        session_key="test-session-key-0123456789abcdefghijklmnopqrstuv",
        refresh_key="test-refresh-key-0123456789abcdefghijklmnopqrstuv",
        data_key="test-data-key-0123456789abcdefghijklmnopqrstuv",
    )


def forge_token(key: str, claims: dict[str, Any], *, algorithm: str = ALGORITHM) -> str:
    """Mint a token *outside* the kit — the negative-test producer."""
    return jwt.encode(claims, key, algorithm=algorithm)


def assert_cookie_flags(
    set_cookie_lines: list[str],
    name: str,
    *,
    http_only: bool,
    secure: bool,
    same_site: str = "Lax",
    path: str | None = None,
) -> None:
    matching = [line for line in set_cookie_lines if line.startswith(f"{name}=")]
    if not matching:
        raise AssertionError(f"cookie {name!r} not set (got {set_cookie_lines})")
    line = matching[0]
    checks = [
        ("HttpOnly" in line, http_only, "HttpOnly"),
        ("Secure" in line, secure, "Secure"),
        (f"samesite={same_site.lower()}" in line.lower(), True, f"SameSite={same_site}"),
    ]
    if path is not None:
        checks.append((f"Path={path}" in line, True, f"Path={path}"))
    for present, expected, label in checks:
        if present != expected:
            raise AssertionError(
                f"cookie {name!r}: expected {label}={'yes' if expected else 'no'} in {line!r}"
            )


def csrf_headers(client: Any, config: AuthConfig | None = None) -> dict[str, str]:
    """The double-submit echo for the app under test.

    `config` names the app's cookie (per-app prefix, co-location cookie isolation); without
    one, the family default `nx_csrf` is assumed (the kit's own test app).
    """
    name = cookie_names(config).csrf if config is not None else "nx_csrf"
    value = client.cookies.get(name)
    if not value:
        raise AssertionError(f"no {name} cookie on the client — log in first")
    return {"X-CSRF-Token": value}


# ---------------------------------------------------------------------------
# OAuth custody/refresh test helpers (plan 52 §13: these cases ride the
# shared kit so every host asserts the same properties)
# ---------------------------------------------------------------------------

def token_response(
    *,
    status_code: int = 200,
    access_token: str = "test-access-token",
    refresh_token: str | None = "test-refresh-token",
    expires_in: float | None = 3600.0,
    scope: str = "calendar.read",
    retry_after: float | None = None,
    **extra_fields: object,
) -> TokenResponse:
    """A scripted token-endpoint reply for :class:`FakeTokenTransport`.

    ``expires_in=None`` omits the field (provider grants without an
    expiry); string ``**extra_fields`` round-trip into the JSON body
    (``error=``/``error_description=`` drive the typed-error tests).
    """
    body: dict[str, object] = {"access_token": access_token, "token_type": "Bearer"}
    if refresh_token is not None:
        body["refresh_token"] = refresh_token
    if expires_in is not None:
        body["expires_in"] = expires_in
    if scope:
        body["scope"] = scope
    body.update(extra_fields)
    return TokenResponse(status_code=status_code, data=body, retry_after=retry_after)


class FakeTokenTransport:
    """Scripted :class:`nx_auth.oauth.TokenTransport` — OAuth tests' network.

    Replies pop left-to-right; an :class:`Exception` entry is raised
    (simulates transport-level failures); an exhausted script asserts
    rather than silently succeeding (an unexpected extra request is a
    test failure, exactly what the single-flight tests pin).
    """

    def __init__(self, *script: TokenResponse | Exception) -> None:
        self._script = list(script)
        self.calls: list[tuple[str, dict[str, str]]] = []

    def post_form(
        self,
        url: str,
        data: Mapping[str, str],
        *,
        headers: Mapping[str, str] | None = None,
    ) -> TokenResponse:
        self.calls.append((url, dict(data)))
        if not self._script:
            raise AssertionError("FakeTokenTransport script exhausted — unexpected extra request")
        step = self._script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def assert_no_token_leak(*objects: object, secrets: Sequence[str]) -> None:
    """The custody assertion: no secret value appears in ``str()``/``repr()``
    of any returned/error object (plan 52 §13 — every host re-asserts
    this against its own surfaces)."""

    def scan(obj: object, where: str) -> None:
        text = f"{obj!s}\n{obj!r}"
        for secret in secrets:
            if secret and secret in text:
                raise AssertionError(
                    f"token material leaked into {where} (a {type(obj).__name__})"
                )

    for obj in objects:
        scan(obj, "a returned surface")


def make_test_app(
    *,
    auth_mode: str | None = "authenticated",
    identity_mode: str = "server",
    demo: bool = False,
    registration: bool = True,
    cookie_secure: bool = False,
    shell_secret: str | None = None,
    require_shell_secret: bool = False,
    shell_exempt_prefixes: tuple[str, ...] = (),
    lockout_threshold: int = 5,
    rate_per_minute: int = 1000,
    step_up_mode: StepUpMode | None = "delta",
    step_up: StepUpVerifier | None = None,
    step_up_store: StepUpProofStore | None = None,
    public_origin: str | None = None,
    route_rules: Sequence[Mapping[str, Any]] | None = None,
    machine_verifier: Any = None,
) -> FastAPI:
    """Batteries-included app: in-memory SQLite, reference stores, audit
    sink, and `install()` applied. `auth_mode=None` simulates a fresh
    DB with no `instance_settings` row (fail-closed ⇒ authenticated).

    `step_up_mode` defaults to the explicit product-local `"delta"` for
    the kit's own tests; pass `"mechanism"` together with a verifier or a
    `step_up_store` to exercise enforcement and the password proof
    endpoint, or `None` to prove install() refuses the unconfigured path.
    """
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    create_all(engine)
    factory = sessionmaker(engine)
    instance = SqlInstanceStore(factory)
    if auth_mode is not None:
        instance.set("auth_mode", auth_mode)
    if demo:
        instance.set("demo_mode", "true")
    app = FastAPI()
    app.state.test_engine = engine
    app.state.test_factory = factory
    rules = tuple(route_rules) if route_rules is not None else ()
    config = AuthConfig(
        iss="testkit",
        identity_mode=identity_mode,  # type: ignore[arg-type]
        registration_enabled=registration,
        cookie_secure=cookie_secure,
        require_shell_secret=require_shell_secret,
        lockout_threshold=lockout_threshold,
        auth_rate_per_minute=rate_per_minute,
        auth_email_rate_per_minute=rate_per_minute,
        public_origin=public_origin,
        route_rules=rules,
    )
    install(
        app,
        config=config,
        ring=make_test_keyring(),
        users=SqlUserStore(factory),
        sessions=SqlSessionStore(factory),
        profiles=SqlProfileStore(factory),
        instance=instance,
        audit=SqlAuditSink(factory),
        step_up_mode=step_up_mode,
        step_up=step_up,
        step_up_store=step_up_store,
        shell_secret=shell_secret,
        shell_exempt_prefixes=shell_exempt_prefixes,
        machine_verifier=machine_verifier,
    )
    return app


def issue_shell_code(app: FastAPI) -> str:
    """Mint a one-time shell bootstrap code for a test app (`js_api` shape)."""
    return str(app.state.auth.shell_bootstrap.issue_code())


__all__ = [
    "CONTRACT_CASES",
    "CONTRACT_CASE_TESTS",
    "FakeTokenTransport",
    "InstanceMode",
    "assert_cookie_flags",
    "assert_no_token_leak",
    "csrf_headers",
    "forge_token",
    "issue_shell_code",
    "make_test_app",
    "make_test_keyring",
    "token_response",
]
