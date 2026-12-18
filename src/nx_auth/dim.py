from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from nx_auth.cookies import (
    clear_present_session_cookies,
    cookie_names,
    parse_cookies,
    set_session_cookies,
    set_shell_cookies,
)
from nx_auth.deps import authenticate_session
from nx_auth.instance import can_accept_local_boot
from nx_auth.session_flow import issue_session
from nx_auth.shell import (
    BootstrapError,
    ShellBootstrapStore,
    read_exchange_code,
    validate_exchange_scope,
)
from nx_auth.tokens import (
    AuthMode,
    TokenError,
    TokenKind,
    family_id_of,
    now_utc,
    verify_token,
)

if TYPE_CHECKING:
    from nx_auth.install import AuthKit

router = APIRouter(prefix="/api/v1/auth/desktop", tags=["auth"])


def _valid_refresh_cookie(kit: AuthKit, token: str | None) -> bool:
    if not token:
        return False
    try:
        claims = verify_token(
            kit.ring, kit.config, kind=TokenKind.REFRESH, token=token
        )
        family_id = family_id_of(claims)
    except (TokenError, ValueError):
        return False
    user = kit.users.get(str(claims["sub"]))
    if user is None or not user.is_active or user.token_version != int(claims["ver"]):
        return False
    family = kit.sessions.get(family_id)
    if family is None or family.user_id != user.id or family.revoked_at is not None:
        return False
    now = now_utc()
    return not (now >= family.absolute_expires_at or now >= family.expires_at)


@router.post("/exchange")
async def desktop_exchange(request: Request) -> JSONResponse:
    """Desktop Identity Mode boot exchange (contract §11 / ADR-0088).

    Precedence: server/web or authenticated desktop answers **404 before any
    cookie/credential/CSRF check**.  Open desktop with a currently valid
    session/refresh cookie answers **403** (valid auth cookies untouched);
    stale/invalid auth cookies are cleared/ignored.  The one-time code comes
    from process memory and is accepted in the JSON body only.
    """
    kit: AuthKit = request.app.state.auth
    if kit.config.identity_mode != "desktop":
        raise HTTPException(status_code=404, detail="Not found")
    if not can_accept_local_boot(kit.state):
        raise HTTPException(status_code=404, detail="Not found")
    try:
        validate_exchange_scope(request.scope)
    except BootstrapError as error:
        raise HTTPException(status_code=error.status, detail=error.detail) from error

    names = cookie_names(kit.config)
    cookies = parse_cookies(request.headers.get("cookie"))
    access_cookie = cookies.get(names.access) or cookies.get(
        f"{kit.config.cookie_prefix}access"
    )
    refresh_cookie = cookies.get(names.refresh)
    access_valid = (
        authenticate_session(kit, access_cookie) is not None
        if access_cookie
        else False
    )
    refresh_valid = _valid_refresh_cookie(kit, refresh_cookie)
    if access_valid or refresh_valid:
        raise HTTPException(status_code=403, detail="Already authenticated")

    stale_names: set[str] = set()
    for candidate in (
        names.access,
        f"{kit.config.cookie_prefix}access",
        names.refresh,
        names.csrf,
    ):
        if candidate in cookies:
            stale_names.add(candidate)
    if access_valid:
        stale_names.discard(names.access)
        stale_names.discard(f"{kit.config.cookie_prefix}access")
    if refresh_valid:
        stale_names.discard(names.refresh)

    from nx_auth.deps import auth_rate_guard

    auth_rate_guard(request, kit)
    try:
        code = await read_exchange_code(request)
    except BootstrapError as error:
        if stale_names:
            response = JSONResponse(
                status_code=error.status,
                content={"detail": error.detail},
                headers={"Cache-Control": "no-store"},
            )
            clear_present_session_cookies(response, kit.config, stale_names)
            return response
        raise HTTPException(status_code=error.status, detail=error.detail) from error
    store: ShellBootstrapStore = kit.shell_bootstrap
    if not store.consume_code(code):
        response = JSONResponse(
            status_code=401,
            content={"detail": "invalid or expired exchange code"},
            headers={"Cache-Control": "no-store"},
        )
        if stale_names:
            clear_present_session_cookies(response, kit.config, stale_names)
        return response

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
    set_shell_cookies(
        response,
        kit.config,
        shell_token=store.shell_token_value,
        marker_token=store.marker_token_value,
    )
    return response
