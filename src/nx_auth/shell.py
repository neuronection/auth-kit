"""Cookie-based desktop shell bootstrap and gate (plan 258 T2.1 / ADR-0088).

The retired ``?shell=`` query secret and legacy shell header are gone:
the shell uses a process-memory one-time bootstrap code (high entropy,
single-use, ~30 s TTL, boot-bound) plus boot-bound HttpOnly SameSite=Strict
shell and desktop-CSP-marker cookies.  ``generate_shell_secret`` remains
only as a server-side per-boot helper and is never sent to a client.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from nx_auth.config import AuthConfig, normalize_origin
from nx_auth.cookies import (
    clear_shell_cookies,
    cookie_names,
    parse_cookies,
    set_shell_cookies,
)

DEFAULT_SHELL_CODE_TTL_SECONDS = 30.0
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_BROWSER_UA_TOKENS = ("mozilla/", "chrome/", "safari/", "firefox/", "edg/", "webkit")


class BootstrapError(Exception):
    """A bootstrap-route refusal with its HTTP status."""

    def __init__(self, status: int, detail: str) -> None:
        self.status = status
        self.detail = detail
        super().__init__(detail)


def generate_shell_secret() -> str:
    """Server-side per-boot secret helper — never sent to a client."""
    return secrets.token_urlsafe(32)


class ShellBootstrapStore:
    """Process-memory one-time shell codes and boot-bound cookie values.

    A new store (process restart / boot) invalidates every old code and every
    old shell/marker cookie value. Codes are stored digest-only, single-use
    and expire after ``ttl_seconds`` (~30 s).
    """

    def __init__(
        self,
        *,
        secret: str | None = None,
        ttl_seconds: float = DEFAULT_SHELL_CODE_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.boot_id = secrets.token_urlsafe(16)
        self._secret = secret or secrets.token_urlsafe(32)
        self.ttl_seconds = float(ttl_seconds)
        self._clock = clock or time.monotonic
        self._codes: dict[str, float] = {}
        self._lock = threading.Lock()
        self._shell_cookie_value = secrets.token_urlsafe(32)
        self._marker_cookie_value = secrets.token_urlsafe(32)
        self._marker_session_token: str | None = None
        self._marker_expires_at: float | None = None

    @property
    def shell_token_value(self) -> str:
        return self._shell_cookie_value

    @property
    def marker_token_value(self) -> str:
        return self._marker_cookie_value

    @property
    def marker_session_token(self) -> str | None:
        return self._marker_session_token

    def rotate_session_marker(
        self,
        *,
        session_token: str | None = None,
        ttl_seconds: float | None = None,
    ) -> str:
        """Rotate the desktop CSP marker (session issuance/refresh/logout).

        When ``session_token`` is given the kit's marker predicate also
        requires that session to still authenticate, so a retained marker
        after logout/session expiry keeps the strict web CSP.
        """
        self._marker_cookie_value = secrets.token_urlsafe(32)
        self._marker_session_token = session_token
        self._marker_expires_at = (
            self._clock() + ttl_seconds if ttl_seconds is not None else None
        )
        return self._marker_cookie_value

    @staticmethod
    def _digest(code: str) -> str:
        return hashlib.sha256(code.encode("utf-8")).hexdigest()

    def issue_code(self) -> str:
        """Mint a fresh high-entropy one-time code (never URL/storage/log)."""
        code = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._codes = {
                digest: expiry
                for digest, expiry in self._codes.items()
                if expiry > now
            }
            self._codes[self._digest(code)] = now + self.ttl_seconds
        return code

    def consume_code(self, code: str | None) -> bool:
        """Validate + consume a one-time code (replay/expiry fail closed)."""
        if not isinstance(code, str) or not code:
            return False
        digest = self._digest(code)
        now = self._clock()
        with self._lock:
            expiry = self._codes.pop(digest, None)
        return expiry is not None and expiry > now

    def validate_shell_cookie(self, value: str | None) -> bool:
        if not value:
            return False
        return hmac.compare_digest(value, self._shell_cookie_value)

    def validate_marker_cookie(self, value: str | None) -> bool:
        if not value:
            return False
        if self._marker_expires_at is not None and self._clock() >= self._marker_expires_at:
            return False
        return hmac.compare_digest(value, self._marker_cookie_value)

    def rotate_boot(self) -> None:
        """Simulate/perform a fresh boot: invalidate codes and cookie values."""
        self.boot_id = secrets.token_urlsafe(16)
        self._shell_cookie_value = secrets.token_urlsafe(32)
        self._marker_cookie_value = secrets.token_urlsafe(32)
        self._marker_session_token = None
        self._marker_expires_at = None
        with self._lock:
            self._codes.clear()


# ---------------------------------------------------------------------------
# Request/header helpers (shared by middleware + endpoints)
# ---------------------------------------------------------------------------


def header_values(scope: Mapping[str, Any], name: str) -> list[str]:
    lowered = name.lower()
    return [
        value.decode("latin-1")
        for key, value in scope.get("headers", [])
        if key.decode("latin-1").lower() == lowered
    ]


def header_map(scope: Mapping[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in scope.get("headers", []):
        name = key.decode("latin-1").lower()
        if name not in result:
            result[name] = value.decode("latin-1")
    return result


def peer_is_loopback(scope: Mapping[str, Any]) -> bool:
    client = scope.get("client")
    if not client:
        return False
    host = str(client[0]).strip().lower()
    return host in _LOOPBACK_HOSTS


def host_header(scope: Mapping[str, Any]) -> str | None:
    hosts = header_values(scope, "host")
    if len(hosts) != 1:
        return None
    host = hosts[0].strip().lower()
    return host or None


def _host_hostname(host: str) -> str | None:
    if not host or "/" in host or "@" in host or " " in host:
        return None
    if host.startswith("["):
        end = host.find("]")
        if end == -1:
            return None
        remainder = host[end + 1 :]
        if remainder and not (remainder.startswith(":") and remainder[1:].isdigit()):
            return None
        return host[1:end]
    if host.count(":") == 1:
        name, port = host.rsplit(":", 1)
        return name if port.isdigit() else None
    if host.count(":") > 1:
        return host
    return host


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    hostname = _host_hostname(host.strip().lower())
    return hostname in _LOOPBACK_HOSTS


def listener_origin(scope: Mapping[str, Any]) -> str | None:
    host = host_header(scope)
    if host is None:
        return None
    scheme = str(scope.get("scheme") or "http").lower()
    if scheme not in ("http", "https"):
        return None
    host_for_url = host
    if host.count(":") > 1 and not host.startswith("["):
        # bare IPv6 Host (::1) needs brackets inside a URL
        host_for_url = f"[{host}]"
    try:
        return normalize_origin(f"{scheme}://{host_for_url}")
    except ValueError:
        return None


def looks_browser(headers: Mapping[str, str], *, cookie_present: bool = False) -> bool:
    if cookie_present:
        return True
    if any(
        header in headers
        for header in ("sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest")
    ):
        return True
    user_agent = headers.get("user-agent", "").lower()
    return any(token in user_agent for token in _BROWSER_UA_TOKENS)


def _cookie_header_present(scope: Mapping[str, Any]) -> bool:
    return bool(parse_cookies(header_map(scope).get("cookie")))


def validate_loopback_origin(scope: Mapping[str, Any]) -> None:
    """Bootstrap exchange Host/loopback/Origin rules shared by arming."""
    if not peer_is_loopback(scope):
        raise BootstrapError(403, "bootstrap requires a loopback peer")
    host = host_header(scope)
    if not is_loopback_host(host):
        raise BootstrapError(403, "bootstrap requires a loopback Host")
    headers = header_map(scope)
    sec_fetch_site = headers.get("sec-fetch-site", "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
        raise BootstrapError(403, "cross-site Sec-Fetch-Site refused")
    expected_origin = listener_origin(scope)
    if expected_origin is None or not is_loopback_host(host):
        raise BootstrapError(403, "invalid loopback listener origin")
    origin = headers.get("origin")
    if origin is not None:
        if origin.strip().lower() == "null":
            raise BootstrapError(403, "null origin refused")
        try:
            normalized = normalize_origin(origin)
        except ValueError as error:
            raise BootstrapError(403, "invalid Origin") from error
        if normalized != expected_origin:
            raise BootstrapError(403, "Origin does not match listener")
    elif looks_browser(headers, cookie_present=_cookie_header_present(scope)):
        raise BootstrapError(403, "browser bootstrap requires same-origin Origin")


def validate_exchange_scope(
    scope: Mapping[str, Any], *, require_json: bool = True
) -> None:
    """Enforce the §4.1/§4.6 bootstrap ``exchange`` rules."""
    validate_loopback_origin(scope)
    headers = header_map(scope)
    query = scope.get("query_string", b"")
    query_text = query.decode("latin-1") if isinstance(query, bytes) else str(query)
    if query_text:
        # Proof/code must travel in the JSON body only (never query/fragment).
        parsed = parse_qs(query_text, keep_blank_values=True)
        if parsed or query_text:
            raise BootstrapError(403, "bootstrap query parameters are refused")
    if require_json:
        content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise BootstrapError(415, "bootstrap requires application/json")
    method = str(scope.get("method", "")).upper()
    if method != "POST":
        raise BootstrapError(405, "bootstrap requires POST")


def validate_refresh_origin(scope: Mapping[str, Any], config: AuthConfig) -> None:
    """Enforce the §4.1/§4.6 bootstrap ``refresh`` Origin carve-out."""
    headers = header_map(scope)
    origin = headers.get("origin")
    if origin is not None:
        stripped = origin.strip()
        if not stripped or stripped.lower() == "null":
            raise BootstrapError(403, "null Origin refused")
        try:
            normalized = normalize_origin(stripped)
        except ValueError as error:
            raise BootstrapError(403, "invalid Origin") from error
        if config.identity_mode == "desktop":
            listener = listener_origin(scope)
            host = host_header(scope)
            if listener is None or not is_loopback_host(host) or normalized != listener:
                raise BootstrapError(403, "desktop refresh requires loopback Origin")
            return
        if config.public_origin:
            if normalized != config.public_origin:
                raise BootstrapError(403, "refresh Origin does not match configured base")
            return
        listener = listener_origin(scope)
        host = host_header(scope)
        if listener is None or not is_loopback_host(host) or normalized != listener:
            raise BootstrapError(403, "unconfigured refresh requires loopback Origin")
        return
    cookies = parse_cookies(headers.get("cookie"))
    refresh_cookie_present = cookie_names(config).refresh in cookies
    if looks_browser(headers, cookie_present=refresh_cookie_present):
        raise BootstrapError(403, "browser refresh requires same-origin Origin")


def exchange_cookie_state(
    kit: Any, cookie_header: str | None
) -> tuple[bool, bool, set[str]]:
    """Compute ``(access_valid, refresh_valid, stale_auth_names)``.

    Returns the names of auth/session cookies that are present but not a
    currently valid session/refresh credential, so exchange paths can clear
    stale jars while leaving valid auth cookies untouched (valid+stale combo).
    """
    from nx_auth.cookies import auth_cookie_names
    from nx_auth.deps import authenticate_session
    from nx_auth.tokens import (
        TokenError,
        TokenKind,
        family_id_of,
        now_utc,
        verify_token,
    )

    names = cookie_names(kit.config)
    cookies = parse_cookies(cookie_header)
    present = {name for name in auth_cookie_names(kit.config) if name in cookies}
    access_token = cookies.get(names.access)
    access_valid = (
        authenticate_session(kit, access_token) is not None
        if access_token
        else False
    )
    refresh_valid = False
    refresh_token = cookies.get(names.refresh)
    if refresh_token:
        try:
            claims = verify_token(
                kit.ring, kit.config, kind=TokenKind.REFRESH, token=refresh_token
            )
            family_id = family_id_of(claims)
            user = kit.users.get(str(claims["sub"]))
            family = kit.sessions.get(family_id)
            now = now_utc()
            refresh_valid = bool(
                user is not None
                and user.is_active
                and user.token_version == int(claims["ver"])
                and family is not None
                and family.user_id == user.id
                and family.revoked_at is None
                and now < family.absolute_expires_at
                and now < family.expires_at
            )
        except (TokenError, ValueError):
            refresh_valid = False
    valid_names: set[str] = set()
    if access_valid:
        valid_names.add(names.access)
        if names.csrf in cookies:
            valid_names.add(names.csrf)
    if refresh_valid:
        valid_names.add(names.refresh)
    return access_valid, refresh_valid, present - valid_names


def parse_exchange_code_body(body: bytes) -> str:
    """Parse the JSON ``{code}`` exchange proof (body only)."""
    try:
        data = json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BootstrapError(401, "invalid exchange code") from error
    if not isinstance(data, dict):
        raise BootstrapError(401, "invalid exchange code")
    code = data.get("code")
    if not isinstance(code, str) or not code:
        raise BootstrapError(401, "exchange code required")
    return code


async def read_exchange_code(request: Request) -> str:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise BootstrapError(415, "bootstrap requires application/json")
    body = await request.body()
    return parse_exchange_code_body(body)


def _cookie_pair_headers(
    config: AuthConfig, store: ShellBootstrapStore
) -> list[tuple[bytes, bytes]]:
    names = cookie_names(config)
    secure = "; Secure" if config.cookie_secure else ""
    values = (
        (names.shell, store.shell_token_value),
        (names.desktop_csp, store.marker_token_value),
    )
    return [
        (
            b"set-cookie",
            f"{name}={value}; Path=/; HttpOnly; SameSite=strict{secure}".encode("ascii"),
        )
        for name, value in values
    ]


def _clear_pair_headers(
    config: AuthConfig, *, shell: bool = True, marker: bool = True
) -> list[tuple[bytes, bytes]]:
    names = cookie_names(config)
    secure = "; Secure" if config.cookie_secure else ""
    headers: list[tuple[bytes, bytes]] = []
    if shell:
        headers.append(
            (
                b"set-cookie",
                f"{names.shell}=; Max-Age=0; Path=/; HttpOnly; SameSite=strict{secure}".encode(
                    "ascii"
                ),
            )
        )
    if marker:
        headers.append(
            (
                b"set-cookie",
                (
                    f"{names.desktop_csp}=; Max-Age=0; Path=/; HttpOnly; "
                    f"SameSite=strict{secure}"
                ).encode("ascii"),
            )
        )
    return headers


def validate_shell_arming_origin(request: Request, kit: Any) -> None:
    """Reject cross-origin login/register/demo in desktop shell-attached mode."""
    if not getattr(kit, "shell_attached", False):
        return
    try:
        validate_loopback_origin(request.scope)
    except BootstrapError as error:
        raise HTTPException(status_code=error.status, detail=error.detail) from error


def arm_shell_response(
    request: Request,
    response: Any,
    kit: Any,
    *,
    session_token: str | None = None,
) -> None:
    """Arm shell+marker on a session response in desktop shell-attached mode."""
    if not getattr(kit, "shell_attached", False):
        return
    try:
        validate_loopback_origin(request.scope)
    except BootstrapError as error:
        raise HTTPException(status_code=error.status, detail=error.detail) from error
    store: ShellBootstrapStore = kit.shell_bootstrap
    store.rotate_session_marker(
        session_token=session_token,
        ttl_seconds=float(kit.config.access_ttl_seconds),
    )
    set_shell_cookies(
        response,
        kit.config,
        shell_token=store.shell_token_value,
        marker_token=store.marker_token_value,
    )


def _system_browser_open_arm_eligible(scope: Mapping[str, Any], kit: Any) -> bool:
    if not getattr(kit, "shell_attached", False):
        return False
    if kit.config.identity_mode != "desktop":
        return False
    if not _can_accept_local_boot(kit):
        return False
    if str(scope.get("method", "")).upper() != "GET":
        return False
    if str(scope.get("path", "")) != "/":
        return False
    query = scope.get("query_string", b"")
    if query:
        return False
    headers = header_map(scope)
    if headers.get("origin") is not None:
        return False
    if headers.get("sec-fetch-site", "").strip().lower() != "none":
        return False
    mode = headers.get("sec-fetch-mode", "").strip().lower()
    if mode != "navigate":
        return False
    if not peer_is_loopback(scope) or not is_loopback_host(host_header(scope)):
        return False
    cookies = parse_cookies(headers.get("cookie"))
    names = cookie_names(kit.config)
    auth_names = {
        names.access,
        f"{kit.config.cookie_prefix}access",
        names.refresh,
        names.csrf,
    }
    return not any(name in cookies for name in auth_names)


def _can_accept_local_boot(kit: Any) -> bool:
    from nx_auth.instance import can_accept_local_boot

    return can_accept_local_boot(kit.state)


class ShellGateMiddleware:
    """Cookie-based shell gate + stale shell/marker clearing.

    Applies to ``session``/``management`` routes only; ``public`` and
    ``bootstrap`` skip; a ``machine`` route bypasses only after RouteClass
    verified its credential.  Also arms shell/marker cookies on the safe
    system-browser open navigation flow when all §4.6 predicates hold.
    """

    def __init__(
        self,
        app: Any,
        *,
        kit: Any,
        exempt_prefixes: tuple[str, ...] = (),
    ) -> None:
        self.app = app
        self.kit = kit
        self.exempt_prefixes = exempt_prefixes

    def _shell_required(self, scope: Mapping[str, Any]) -> bool:
        state = scope.get("state") or {}
        route_class = state.get("nx_route_class")
        if route_class in ("public", "bootstrap"):
            return False
        if route_class == "machine":
            return False
        if state.get("nx_route_shell_exempt"):
            return False
        path: str = scope.get("path", "")
        return not any(path.startswith(prefix) for prefix in self.exempt_prefixes)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        kit = self.kit
        store: ShellBootstrapStore = kit.shell_bootstrap
        config: AuthConfig = kit.config
        headers = header_map(scope)
        cookies = parse_cookies(headers.get("cookie"))
        names = cookie_names(config)
        shell_present = names.shell in cookies
        marker_present = names.desktop_csp in cookies
        shell_valid = store.validate_shell_cookie(cookies.get(names.shell))
        marker_valid = store.validate_marker_cookie(cookies.get(names.desktop_csp))
        stale_shell = shell_present and not shell_valid
        stale_marker = marker_present and not marker_valid
        arm_browser = _system_browser_open_arm_eligible(scope, kit)
        enabled = bool(getattr(kit, "shell_attached", False))
        if arm_browser:
            store.rotate_session_marker(
                ttl_seconds=float(config.access_ttl_seconds)
            )

        if enabled and self._shell_required(scope) and not shell_valid:
            body = b'{"detail":"invalid shell session"}'
            extra = _clear_pair_headers(config, shell=True, marker=True)
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        *extra,
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        async def send_with_cookies(message: Any) -> None:
            if message["type"] == "http.response.start":
                append: list[tuple[bytes, bytes]] = []
                if stale_shell or stale_marker:
                    append.extend(
                        _clear_pair_headers(
                            config,
                            shell=not shell_present or stale_shell,
                            marker=not marker_present or stale_marker,
                        )
                    )
                if arm_browser:
                    append.extend(_cookie_pair_headers(config, store))
                if append:
                    message["headers"] = [*message.get("headers", []), *append]
            await send(message)

        await self.app(scope, receive, send_with_cookies)


router = APIRouter(prefix="/api/v1/shell", tags=["shell"])


@router.post("/exchange")
async def shell_exchange(request: Request) -> JSONResponse:
    """Exact shell re-arm / pre-login arm: sets only shell + marker cookies.

    Never mints, changes or clears a session.  Open desktop accepts the
    one-time code proof without a session; any request presenting a session
    cookie must also prove a valid session plus the CSRF echo.
    """
    kit: Any = request.app.state.auth
    if kit.config.identity_mode != "desktop" or not getattr(
        kit, "shell_attached", False
    ):
        raise HTTPException(status_code=404, detail="Not found")
    try:
        validate_exchange_scope(request.scope)
    except BootstrapError as error:
        raise HTTPException(status_code=error.status, detail=error.detail) from error
    from nx_auth.deps import auth_rate_guard, authenticate_session

    auth_rate_guard(request, kit)
    names = cookie_names(kit.config)
    cookies = request.cookies
    session_cookie_present = any(
        name in cookies
        for name in (
            names.access,
            f"{kit.config.cookie_prefix}access",
            names.refresh,
        )
    )
    rearm_session_token: str | None = None
    if session_cookie_present:
        token = cookies.get(names.access) or cookies.get(f"{kit.config.cookie_prefix}access")
        principal = authenticate_session(kit, token) if token else None
        if principal is None:
            raise HTTPException(status_code=403, detail="invalid session for shell re-arm")
        rearm_session_token = token
        csrf_cookie = cookies.get(names.csrf, "")
        presented = request.headers.get("x-csrf-token", "")
        if (
            not csrf_cookie
            or not presented
            or not hmac.compare_digest(csrf_cookie, presented)
        ):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")
    try:
        code = await read_exchange_code(request)
    except BootstrapError as error:
        raise HTTPException(status_code=error.status, detail=error.detail) from error
    store: ShellBootstrapStore = kit.shell_bootstrap
    if not store.consume_code(code):
        raise HTTPException(status_code=401, detail="invalid or expired exchange code")
    response = JSONResponse(
        status_code=200,
        content={"detail": "Shell armed"},
        headers={"Cache-Control": "no-store"},
    )
    store.rotate_session_marker(
        session_token=rearm_session_token,
        ttl_seconds=float(kit.config.access_ttl_seconds),
    )
    set_shell_cookies(
        response,
        kit.config,
        shell_token=store.shell_token_value,
        marker_token=store.marker_token_value,
    )
    return response


__all__ = [
    "DEFAULT_SHELL_CODE_TTL_SECONDS",
    "BootstrapError",
    "ShellBootstrapStore",
    "ShellGateMiddleware",
    "arm_shell_response",
    "clear_shell_cookies",
    "exchange_cookie_state",
    "generate_shell_secret",
    "header_map",
    "header_values",
    "host_header",
    "is_loopback_host",
    "listener_origin",
    "looks_browser",
    "parse_exchange_code_body",
    "peer_is_loopback",
    "read_exchange_code",
    "router",
    "validate_exchange_scope",
    "validate_loopback_origin",
    "validate_refresh_origin",
    "validate_shell_arming_origin",
]
