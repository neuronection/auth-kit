"""Step-up re-authentication seam and the reference password proof.

The kit owns the closed action vocabulary, the enforcement point and (from
0.8.0) a reusable password proof primitive; the *store* that keeps the
proof is product-owned. Only the product knows which factors its accounts
have enrolled (local password, TOTP, WebAuthn, a federated assertion), so a
product that wants TOTP/WebAuthn supplies its own :class:`StepUpVerifier`.
The shipped :class:`PasswordStepUpVerifier` + :class:`StepUpProofStore`
pair is the DB-backed password mechanism most products can adopt unchanged
(health's pattern, without Redis).

Install a :class:`StepUpVerifier` and the kit's sensitive user-admin
endpoints (role/admin change, password reset, force-logout) refuse a
missing proof with ``403 step_up_required {code, action}``. Without a
verifier the kit keeps the previous behavior (a product-local step-up
delta); this is deliberate: the seam must not fake a mechanism a product
does not have.

Products may also gate their own routes with
``Depends(require_step_up(StepUpAction.EXPORT))``.

The closed vocabulary carries both the user-admin actions and the
product-delta configuration actions (``ai_config`` provider/model/settings,
``persona_admin`` persona lifecycle, ``tool_connector`` MCP/tool connector
settings and credential tokens). A proof for one action never authorizes
another.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING, Literal, Protocol, runtime_checkable

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from nx_auth.deps import auth_rate_guard, get_current_user
from nx_auth.lockout import LockoutState, is_locked, register_failure
from nx_auth.passwords import verify_password_or_dummy
from nx_auth.principal import Principal
from nx_auth.tokens import now_utc

if TYPE_CHECKING:
    from nx_auth.install import AuthKit

#: `mechanism` enforces a `StepUpVerifier`; `delta` is the explicit,
#: documented product-local exception (no verifier installed).
StepUpMode = Literal["mechanism", "delta"]

#: Default lifetime of a password proof. Short on purpose: a proof is a
#: fresh re-authentication, not a long-lived elevation.
DEFAULT_STEP_UP_TTL_SECONDS = 600


class StepUpAction(StrEnum):
    """Closed action set: a proof for one action never authorizes another."""

    ROLE_CHANGE = "role_change"
    GRANT_ADMIN = "grant_admin"
    EXPORT = "export"
    BREAK_GLASS = "break_glass"
    MFA_CHANGE = "mfa_change"
    TENANT_SWITCH = "tenant_switch"
    BULK = "bulk"
    RESET_CREDENTIAL = "reset_credential"
    FORCE_LOGOUT = "force_logout"
    DELETE = "delete"
    AI_CONFIG = "ai_config"
    PERSONA_ADMIN = "persona_admin"
    TOOL_CONNECTOR = "tool_connector"


@runtime_checkable
class StepUpProofStore(Protocol):
    """Product-owned persistence for issued step-up proofs.

    `register` records (or replaces) the proof for one
    ``(family_id, action)`` pair; `valid` answers whether that pair holds
    an unexpired proof at `now`. The kit never stores proofs itself: a
    product's SQL store implements this protocol (an Alembic table keyed by
    the session family, with the method names and expiry), and tests use
    :class:`InMemoryStepUpStore`.

    Proofs are **family-bound** — a proof minted in one session family must
    never authorize another family, even for the same user.
    """

    def register(
        self,
        *,
        family_id: str,
        action: StepUpAction,
        methods: Sequence[str],
        issued_at: datetime,
        expires_at: datetime,
    ) -> None: ...

    def valid(self, *, family_id: str, action: StepUpAction, now: datetime) -> bool: ...


@dataclass
class InMemoryStepUpStore:
    """Reference `StepUpProofStore` for tests and single-process setups.

    Thread-safe and lazily pruned: `register` drops proofs that already
    expired, so a caller cannot grow the map without bound. Do not use it
    behind multiple workers — proofs must be shared (the product's SQL
    table) for a proof issued by one process to verify in another.
    """

    _proofs: dict[tuple[str, StepUpAction], tuple[datetime, datetime, tuple[str, ...]]] = field(
        default_factory=dict
    )
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def register(
        self,
        *,
        family_id: str,
        action: StepUpAction,
        methods: Sequence[str],
        issued_at: datetime,
        expires_at: datetime,
    ) -> None:
        with self._lock:
            self._proofs = {
                key: value
                for key, value in self._proofs.items()
                if value[1] > issued_at
            }
            self._proofs[(family_id, action)] = (
                issued_at,
                expires_at,
                tuple(methods),
            )

    def valid(self, *, family_id: str, action: StepUpAction, now: datetime) -> bool:
        with self._lock:
            entry = self._proofs.get((family_id, action))
        return entry is not None and now < entry[1]

    def clear(self) -> None:
        """Drop every proof (test isolation)."""
        with self._lock:
            self._proofs.clear()


@dataclass(frozen=True)
class PasswordStepUpVerifier:
    """The kit's password proof mechanism over a `StepUpProofStore`.

    The product issues a proof with `PasswordStepUpVerifier.ttl_seconds`
    lifetime (the kit's ``POST /api/v1/auth/step-up`` does this after
    verifying the caller's current password); `verify` only checks the
    store. A missing `principal.family_id` cannot be proven family-bound,
    so it fails closed with ``403 step_up_unavailable`` rather than
    silently allowing or denying as if a proof had been attempted.
    """

    store: StepUpProofStore
    ttl_seconds: int = DEFAULT_STEP_UP_TTL_SECONDS

    def verify(
        self, *, request: Request, principal: Principal, action: StepUpAction
    ) -> bool:
        del request
        family_id = principal.family_id
        if family_id is None:
            raise HTTPException(
                status_code=403, detail={"code": "step_up_unavailable"}
            )
        return self.store.valid(family_id=family_id, action=action, now=now_utc())


@runtime_checkable
class StepUpVerifier(Protocol):
    """Product-supplied proof check.

    `verify` must return `True` only for a fresh, session-bound proof for
    exactly this principal and action. Raising fails closed (the request
    is denied and a 500 surfaces; products should raise only for real
    verifier faults).
    """

    def verify(
        self, *, request: Request, principal: Principal, action: StepUpAction
    ) -> bool: ...


def _denied(action: StepUpAction) -> HTTPException:
    return HTTPException(
        status_code=403,
        detail={"code": "step_up_required", "action": action.value},
    )


def enforce_step_up(
    kit: AuthKit, request: Request, principal: Principal, action: StepUpAction
) -> None:
    """Enforce the configured step-up mode for a sensitive action.

    `step_up_mode="delta"` is the explicit product-local exception and
    performs no check (the product must record its dated delta).
    `step_up_mode="mechanism"` requires a verifier; a missing verifier is
    a configuration error, never a silent allow. Proof and refusal are
    audited (`auth.step_up`, outcome `ok`/`denied`); the audit write is
    fail-closed, so a broken required audit lane cannot silently
    authorize a sensitive mutation.
    """
    if kit.step_up_mode == "delta":
        return
    verifier = kit.step_up
    if verifier is None:  # pragma: no cover - install() refuses this
        raise RuntimeError("step_up_mode='mechanism' requires a StepUpVerifier")
    try:
        allowed = verifier.verify(request=request, principal=principal, action=action)
    except Exception:
        kit.record(
            actor=principal.user_id,
            action="auth.step_up",
            resource=action.value,
            outcome="denied",
        )
        raise
    kit.record(
        actor=principal.user_id,
        action="auth.step_up",
        resource=action.value,
        outcome="ok" if allowed else "denied",
    )
    if not allowed:
        raise _denied(action)


def require_step_up(action: StepUpAction) -> Callable[..., Principal]:
    """Route dependency factory for a product's own sensitive endpoints.

    Usage::

        @router.post("/export", dependencies=[Depends(require_step_up(StepUpAction.EXPORT))])
        def export(...) -> ...: ...
    """

    def dependency(
        request: Request, principal: Principal = Depends(get_current_user)
    ) -> Principal:
        kit: AuthKit = request.app.state.auth
        enforce_step_up(kit, request, principal, action)
        return principal

    return dependency


# ---------------------------------------------------------------------------
# POST /api/v1/auth/step-up — issue a password proof for the current family
# ---------------------------------------------------------------------------

#: Mounted by `install()` only when a `PasswordStepUpVerifier` is configured,
#: so an install without the mechanism keeps answering 404 on the path.
step_up_router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class StepUpProofIn(BaseModel):
    action: StepUpAction
    password: str = Field(min_length=1, max_length=1024)


def _step_up_failed() -> HTTPException:
    # One generic answer for every failure (unknown account state, no
    # password enrolled, wrong password) — never an oracle.
    return HTTPException(status_code=401, detail={"code": "step_up_failed"})


@step_up_router.post("/step-up")
def issue_step_up_proof(
    body: StepUpProofIn,
    request: Request,
    principal: Principal = Depends(get_current_user),
) -> JSONResponse:
    """Re-authenticate the current family's password and register a proof.

    The proof is bound to the **session family** and the requested
    `StepUpAction`; it is also bound by the verifier's TTL. The password is
    verified with the kit's user store/password helper, under the same
    dual per-IP/per-account rate limit and lockout counter as the other
    password-confirming actions, and is never persisted, logged or audited.
    """
    kit: AuthKit = request.app.state.auth
    verifier = kit.step_up
    if kit.step_up_store is None or not isinstance(verifier, PasswordStepUpVerifier):
        # The router is mounted only for this configuration; keep a
        # fail-closed answer if a product swaps state at runtime.
        raise HTTPException(status_code=404, detail="Not found")
    # Register into the store the verifier reads — the two are the same
    # store by install()'s contract, and this keeps a runtime swap honest.
    store = verifier.store
    if principal.family_id is None:
        # A family-bound proof is impossible without a session family.
        kit.record(
            actor=principal.user_id,
            action="auth.step_up",
            resource=body.action.value,
            outcome="denied",
        )
        raise HTTPException(
            status_code=403, detail={"code": "step_up_unavailable"}
        )
    user = kit.users.get(principal.user_id)
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    auth_rate_guard(request, kit, with_email=user.email)
    state = LockoutState(
        failed_login_attempts=user.failed_login_attempts,
        locked_until=user.locked_until,
        threshold=kit.config.lockout_threshold,
        lockout_minutes=kit.config.lockout_minutes,
    )
    if is_locked(state):
        raise HTTPException(status_code=423, detail="Account locked; try again later")
    if not verify_password_or_dummy(body.password, user.password_hash):
        failed = register_failure(state)
        kit.users.set_login_failures(
            user.id, failed.failed_login_attempts, failed.locked_until
        )
        kit.record(
            actor=principal.user_id,
            action="auth.step_up",
            resource=body.action.value,
            outcome="denied",
        )
        if is_locked(failed):
            raise HTTPException(status_code=423, detail="Account locked; try again later")
        raise _step_up_failed()
    kit.users.reset_login_failures(user.id)
    issued_at = now_utc()
    expires_at = issued_at + timedelta(seconds=verifier.ttl_seconds)
    store.register(
        family_id=principal.family_id,
        action=body.action,
        methods=("password",),
        issued_at=issued_at,
        expires_at=expires_at,
    )
    kit.record(
        actor=principal.user_id, action="auth.step_up", resource=body.action.value
    )
    return JSONResponse(
        status_code=200,
        content={"action": body.action.value, "expires_at": expires_at.isoformat()},
    )


__all__ = [
    "DEFAULT_STEP_UP_TTL_SECONDS",
    "InMemoryStepUpStore",
    "PasswordStepUpVerifier",
    "StepUpAction",
    "StepUpMode",
    "StepUpProofStore",
    "StepUpVerifier",
    "enforce_step_up",
    "issue_step_up_proof",
    "require_step_up",
    "step_up_router",
]
