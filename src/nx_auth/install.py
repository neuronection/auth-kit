from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI

from nx_auth.audit import AuditEvent, AuditSink, NullAuditSink
from nx_auth.config import AuthConfig
from nx_auth.cookies import (
    DEFAULT_CSRF_EXEMPT_PREFIXES,
    CsrfMiddleware,
    cookie_names,
    session_cookie_names,
)
from nx_auth.instance import InstanceState, read_state
from nx_auth.keys import KeyRing
from nx_auth.protocols import EmailAlreadyExists, ProfileStore, UserRecord
from nx_auth.ratelimit import RateLimiter
from nx_auth.route_classes import RouteClassifier, build_classifier, normalize_path
from nx_auth.shell import ShellBootstrapStore, ShellGateMiddleware

if TYPE_CHECKING:
    from nx_auth.protocols import InstanceStore, SessionStore, UserStore
    from nx_auth.stepup import StepUpMode, StepUpProofStore, StepUpVerifier


@dataclass
class AuthKit:
    """Everything the auth surface needs, registered on `app.state.auth`
    by `install()` — handlers and dependencies reach it per request."""

    config: AuthConfig
    ring: KeyRing
    users: UserStore
    sessions: SessionStore
    instance: InstanceStore
    profiles: ProfileStore | None = None
    audit: AuditSink = field(default_factory=NullAuditSink)
    shell_secret: str | None = None
    owner_email: str = "owner@local"
    ip_limiter: RateLimiter = field(default_factory=RateLimiter)
    email_limiter: RateLimiter = field(default_factory=RateLimiter)
    # Appended last so existing positional `AuthKit(...)` construction keeps
    # its field order. Install() always sets the mode and verifier.
    step_up: StepUpVerifier | None = None
    step_up_mode: StepUpMode = "delta"
    #: Proof persistence for the kit's password mechanism. Present only when
    #: `PasswordStepUpVerifier` is configured; products' SQL stores implement
    #: `StepUpProofStore`.
    step_up_store: StepUpProofStore | None = None
    #: Process-memory one-time shell codes + boot-bound cookie values.
    shell_bootstrap: ShellBootstrapStore = field(default_factory=ShellBootstrapStore)
    #: Product-provided seam verifying scoped machine credentials on
    #: `machine` routes (`verifier(scope, token)` or `verifier(token)`).
    machine_verifier: Any = None

    @property
    def shell_attached(self) -> bool:
        return self.config.identity_mode == "desktop" and (
            self.config.require_shell_secret or self.shell_secret is not None
        )

    def issue_shell_code(self) -> str:
        """Mint a one-time shell bootstrap code for `js_api`."""
        return self.shell_bootstrap.issue_code()

    def desktop_csp_marker_valid(self, marker: str | None) -> bool:
        """Desktop CSP marker predicate bound to the live boot/session.

        A retained marker from a logged-out or expired session fails: the
        marker value must match the current rotated value and any bound
        session token must still authenticate.
        """
        if not self.shell_bootstrap.validate_marker_cookie(marker):
            return False
        session_token = self.shell_bootstrap.marker_session_token
        if session_token is None:
            return True
        from nx_auth.deps import authenticate_session

        return authenticate_session(self, session_token) is not None

    @property
    def state(self) -> InstanceState:
        return read_state(self.instance, self.config.identity_mode)

    def record(
        self, *, actor: str, action: str, resource: str = "", outcome: str = "ok"
    ) -> None:
        self.audit.record(
            AuditEvent(actor=actor, action=action, resource=resource, outcome=outcome)
        )

    def ensure_profile(self, user_id: str) -> None:
        if self.profiles is None:
            return
        if self.profiles.count_for(user_id) == 0:
            self.profiles.create(user_id=user_id, name="Default", is_default=True)

    def provision_owner(self) -> UserRecord:
        """DIM implicit owner (contract §11): password-less local
        admin + Default profile, idempotent, no wizard, no email."""
        existing = self.users.get_by_email(self.owner_email)
        if existing is not None:
            return existing
        try:
            created = self.users.create(
                email=self.owner_email, password_hash=None, is_admin=True
            )
        except EmailAlreadyExists:
            raced = self.users.get_by_email(self.owner_email)
            if raced is None:  # pragma: no cover - defensive
                raise
            return raced
        return created


def install(
    app: FastAPI,
    *,
    config: AuthConfig,
    ring: KeyRing,
    users: UserStore,
    sessions: SessionStore,
    instance: InstanceStore,
    profiles: ProfileStore | None = None,
    audit: AuditSink | None = None,
    step_up_mode: StepUpMode | None = None,
    step_up: StepUpVerifier | None = None,
    step_up_store: StepUpProofStore | None = None,
    shell_secret: str | None = None,
    shell_exempt_prefixes: tuple[str, ...] = (),
    owner_email: str = "owner@local",
    route_rules: tuple[Any, ...] | None = None,
    machine_verifier: Any = None,
) -> AuthKit:
    """Wire the family auth surface onto a FastAPI app.

    - mounts `/api/v1/auth/*` (contract §12 paths);
    - mounts `/api/v1/auth/desktop/exchange` **only** in
      `identity_mode=desktop` — the server entrypoint has no route;
    - mounts `/api/v1/me/*` (account self-service) and
      `/api/v1/admin/*` (user management, instance mode) at their exact
      §12 paths — both require a session;
    - adds the route-class middleware (normalize/classify, machine/
      management/bootstrap rules; declared via `route_rules` or
      `AuthConfig.route_rules`, with a backward-compatible default set);
    - adds the cookie shell gate when desktop shell-attached
      (`require_shell_secret` or `shell_secret`); `shell_exempt_prefixes`
      lists navigation-served content routes (PDF iframes, `<img>`) that
      skip the shell cookie but must stay session-authenticated and
      owner-scoped;
    - registers middleware outermost → innermost: RouteClass →
      ShellGate → CSRF → SessionAuth.

    `step_up_mode` is mandatory: `"mechanism"` requires a
    `StepUpVerifier` and enforces it on the sensitive admin routes;
    `"delta"` is the explicit, recorded product-local exception. An
    unconfigured install fails boot rather than silently skipping the
    check.

    `step_up_store` opts into the kit's password proof primitive and
    mounts `POST /api/v1/auth/step-up`: pass the product's
    `StepUpProofStore` (SQL table) and, optionally, an explicit
    `PasswordStepUpVerifier(store)` as `step_up`. With only the store the
    kit builds `PasswordStepUpVerifier(store)`; with only
    `step_up=PasswordStepUpVerifier(store)` the endpoint mounts from the
    verifier's store. A non-password verifier never mounts the endpoint —
    that product owns its own proof issuance.
    """
    if step_up_mode is None:
        raise ValueError(
            "install() requires step_up_mode='mechanism' or 'delta': "
            "server admin routes must declare how step-up is enforced"
        )
    from nx_auth.stepup import PasswordStepUpVerifier, step_up_router

    if step_up_mode == "mechanism":
        if step_up is None:
            if step_up_store is None:
                raise ValueError(
                    "step_up_mode='mechanism' requires a StepUpVerifier "
                    "(or a step_up_store for the kit's password mechanism)"
                )
            step_up = PasswordStepUpVerifier(step_up_store)
        if step_up_store is not None:
            if not isinstance(step_up, PasswordStepUpVerifier):
                raise ValueError(
                    "step_up_store requires the kit's PasswordStepUpVerifier; "
                    "a product factor owns its own proof endpoint"
                )
            if step_up.store is not step_up_store:
                raise ValueError(
                    "step_up_store and PasswordStepUpVerifier(store) name "
                    "different stores; pass one store"
                )
        elif isinstance(step_up, PasswordStepUpVerifier):
            # The verifier carries the store: mount the password endpoint.
            step_up_store = step_up.store
    else:  # delta
        if step_up is not None:
            raise ValueError(
                "step_up_mode='delta' cannot take a StepUpVerifier; declare 'mechanism'"
            )
        if step_up_store is not None:
            raise ValueError(
                "step_up_mode='delta' cannot take a step_up_store; declare 'mechanism'"
            )

    from nx_auth.dim import router as desktop_router
    from nx_auth.router import router as auth_router
    from nx_auth.shell import router as shell_router
    from nx_auth.user_admin import admin_router, me_router

    effective_rules = (
        route_rules
        if route_rules is not None
        else (config.route_rules or _default_route_rules(config))
    )
    classifier: RouteClassifier = build_classifier(effective_rules)

    kit = AuthKit(
        config=config,
        ring=ring,
        users=users,
        sessions=sessions,
        instance=instance,
        profiles=profiles,
        audit=audit if audit is not None else NullAuditSink(),
        shell_secret=shell_secret,
        owner_email=owner_email,
        ip_limiter=RateLimiter(per_minute=config.auth_rate_per_minute),
        email_limiter=RateLimiter(per_minute=config.auth_email_rate_per_minute),
        step_up=step_up,
        step_up_mode=step_up_mode,
        step_up_store=step_up_store,
        shell_bootstrap=ShellBootstrapStore(secret=shell_secret),
        machine_verifier=machine_verifier,
    )
    app.state.auth = kit
    app.state.route_classifier = classifier
    app.include_router(auth_router)
    app.include_router(shell_router)
    if step_up_store is not None:
        # Mounted only with the password mechanism configured: an install
        # without it keeps answering 404 on the path.
        app.include_router(step_up_router)
    app.include_router(me_router)
    app.include_router(admin_router)
    if config.identity_mode == "desktop":
        app.include_router(desktop_router)

    # Runtime order (outermost → innermost):
    # product RequestId → RouteClass → ShellGate → CSRF → SessionAuth →
    # product profile binding → router.  Starlette adds middleware at the
    # front, so register innermost first.
    from nx_auth.enforcement import RouteClassMiddleware, SessionAuthMiddleware

    app.add_middleware(
        SessionAuthMiddleware, kit=kit, exempt_prefixes=config.auth_exempt_prefixes
    )
    app.add_middleware(
        CsrfMiddleware,
        cookie_name=cookie_names(config).csrf,
        exempt_prefixes=DEFAULT_CSRF_EXEMPT_PREFIXES,
        session_cookie_names=session_cookie_names(config),
    )
    if config.cookie_prefix != "nx_":
        # Plan 70 D4/H2: expire pre-prefix nx_* cookies on sight so a
        # renamed deployment cannot be shadowed by stale jar entries.
        from nx_auth.cookies import LegacyCookieClearingMiddleware

        app.add_middleware(LegacyCookieClearingMiddleware)
    app.add_middleware(
        ShellGateMiddleware, kit=kit, exempt_prefixes=shell_exempt_prefixes
    )
    app.add_middleware(RouteClassMiddleware, kit=kit, classifier=classifier)
    return kit


def _default_route_rules(config: AuthConfig) -> list[dict[str, Any]]:
    """Backward-compatible rule set for products that have not declared
    their own route-class rules yet: the historical exempt prefixes plus
    the kit's own exact bootstrap/refresh routes and the fail-closed
    `/api` session catch-all."""
    rules: list[dict[str, Any]] = []
    for prefix in config.auth_exempt_prefixes:
        rules.append(
            {
                "match": "prefix",
                "path": normalize_path(prefix),
                "route_class": "public",
            }
        )
    rules.extend(
        [
            {
                "match": "exact",
                "path": "/api/v1/auth/me",
                "route_class": "session",
            },
            {
                "match": "exact",
                "path": "/api/v1/auth/logout",
                "route_class": "session",
            },
            {
                "match": "exact",
                "path": "/api/v1/auth/logout-all",
                "route_class": "session",
            },
            {
                "match": "prefix",
                "path": "/api/v1/auth/step-up",
                "route_class": "session",
            },
            {
                "match": "exact",
                "path": "/api/v1/auth/desktop/exchange",
                "route_class": "bootstrap",
                "bootstrap_kind": "exchange",
            },
            {
                "match": "exact",
                "path": "/api/v1/shell/exchange",
                "route_class": "bootstrap",
                "bootstrap_kind": "exchange",
            },
            {
                "match": "exact",
                "path": "/api/v1/me/mcp-clients/exchange",
                "route_class": "bootstrap",
                "bootstrap_kind": "exchange",
            },
            {
                "match": "exact",
                "path": "/api/v1/auth/refresh",
                "route_class": "bootstrap",
                "bootstrap_kind": "refresh",
            },
            {
                "match": "mount",
                "path": "/",
                "route_class": "public",
                "static": True,
            },
            {
                "match": "prefix",
                "path": "/api",
                "route_class": "session",
                "catch_all": True,
            },
        ]
    )
    return rules


def audit_rows(engine: Any) -> list[dict[str, Any]]:
    """Test/ops helper: read the `audit_events` table back as dicts."""
    from sqlalchemy import select
    from sqlalchemy.orm import sessionmaker

    from nx_auth.sqlalchemy_stores import AuditEventRow

    factory = sessionmaker(engine)
    with factory() as session:
        rows = session.scalars(select(AuditEventRow)).all()
        return [
            {
                "actor": row.actor,
                "action": row.action,
                "resource": row.resource,
                "outcome": row.outcome,
                "details": dict(row.details or {}),
            }
            for row in rows
        ]
