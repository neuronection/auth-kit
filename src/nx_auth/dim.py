from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from nx_auth.cookies import (
    clear_present_session_cookies,
    set_session_cookies,
    set_shell_cookies,
)
from nx_auth.instance import can_accept_local_boot
from nx_auth.session_flow import issue_session
from nx_auth.shell import (
    BootstrapError,
    ShellBootstrapStore,
    exchange_cookie_state,
    read_exchange_code,
    validate_exchange_scope,
)
from nx_auth.tokens import AuthMode

if TYPE_CHECKING:
    from nx_auth.install import AuthKit

router = APIRouter(prefix="/api/v1/auth/desktop", tags=["auth"])


def _desktop_error(
    kit: AuthKit,
    status: int,
    detail: str,
    stale_names: set[str],
    *,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    response = JSONResponse(
        status_code=status,
        content={"detail": detail},
        headers={"Cache-Control": "no-store", **(headers or {})},
    )
    if stale_names:
        clear_present_session_cookies(response, kit.config, stale_names)
    return response


@router.post("/exchange")
async def desktop_exchange(request: Request) -> JSONResponse:
    """Desktop Identity Mode boot exchange (contract §11 / ADR-0088).

    Precedence: server/web or authenticated desktop answers **404 before any
    cookie/credential/CSRF check**.  Open desktop with a currently valid
    session/refresh cookie answers **403** (valid auth cookies untouched;
    stale cookies in a valid+stale jar are cleared); stale/invalid auth
    cookies are cleared/ignored on every later refusal path.  The one-time
    code comes from process memory and is accepted in the JSON body only.
    """
    kit: AuthKit = request.app.state.auth
    if kit.config.identity_mode != "desktop":
        raise HTTPException(status_code=404, detail="Not found")
    if not can_accept_local_boot(kit.state):
        raise HTTPException(status_code=404, detail="Not found")
    access_valid, refresh_valid, stale_names = exchange_cookie_state(
        kit, request.headers.get("cookie")
    )
    try:
        validate_exchange_scope(request.scope)
    except BootstrapError as error:
        return _desktop_error(kit, error.status, error.detail, stale_names)
    if access_valid or refresh_valid:
        return _desktop_error(kit, 403, "Already authenticated", stale_names)

    from nx_auth.deps import auth_rate_guard

    try:
        auth_rate_guard(request, kit)
    except HTTPException as error:
        retry = error.headers or {}
        return _desktop_error(
            kit,
            error.status_code,
            str(error.detail),
            stale_names,
            headers={str(k): str(v) for k, v in retry.items()},
        )
    try:
        code = await read_exchange_code(request)
    except BootstrapError as error:
        return _desktop_error(kit, error.status, error.detail, stale_names)
    store: ShellBootstrapStore = kit.shell_bootstrap
    if not store.consume_code(code):
        return _desktop_error(
            kit, 401, "invalid or expired exchange code", stale_names
        )

    owner = kit.provision_owner()
    kit.ensure_profile(owner.id)
    access, _refresh, csrf = issue_session(
        kit, owner, auth_mode=AuthMode.LOCAL_BOOT, label="desktop", with_refresh=False
    )
    kit.record(actor=owner.id, action="auth.desktop_exchange", resource=owner.id)
    response = JSONResponse(
        status_code=200, content=owner.public, headers={"Cache-Control": "no-store"}
    )
    if stale_names:
        clear_present_session_cookies(response, kit.config, stale_names)
    set_session_cookies(
        response, kit.config, access_token=access, refresh_token=None, csrf_token=csrf
    )
    store.rotate_session_marker(
        session_token=access,
        ttl_seconds=float(kit.config.access_ttl_seconds),
    )
    set_shell_cookies(
        response,
        kit.config,
        shell_token=store.shell_token_value,
        marker_token=store.marker_token_value,
    )
    return response


__all__ = ["router"]
