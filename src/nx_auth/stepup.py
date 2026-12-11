"""Step-up re-authentication seam.

The kit owns the closed action vocabulary and the enforcement point; the
*proof* (TOTP, WebAuthn, a fresh password/federated assertion, or a
session-bound server-side record) belongs to the product, because only the
product knows which factors its accounts have enrolled.

Install a :class:`StepUpVerifier` and the kit's sensitive user-admin
endpoints (role/admin change, password reset, force-logout) refuse a
missing proof with ``403 step_up_required {code, action}``. Without a
verifier the kit keeps the previous behavior (a product-local step-up
delta); this is deliberate: the seam must not fake a mechanism a product
does not have.

Products may also gate their own routes with
``Depends(require_step_up(StepUpAction.EXPORT))``.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from fastapi import Depends, HTTPException, Request

from nx_auth.deps import get_current_user
from nx_auth.principal import Principal

if TYPE_CHECKING:
    from nx_auth.install import AuthKit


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
    """Enforce the installed verifier, or no-op when none is installed.

    Proof and refusal are audited (`auth.step_up`, outcome `ok`/`denied`).
    The audit write is fail-closed: a broken required audit lane must not
    silently authorize a sensitive mutation.
    """
    verifier = kit.step_up
    if verifier is None:
        return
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


__all__ = [
    "StepUpAction",
    "StepUpVerifier",
    "enforce_step_up",
    "require_step_up",
]
