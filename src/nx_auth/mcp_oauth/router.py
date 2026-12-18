"""HTTP surface for the native-device/MCP OAuth server (default-off).

All routes are unmounted unless ``MCP_REMOTE_ENABLED=true``.  Token, authorize,
device, revoke and metadata/JWKS routes are ``public`` route-class (cookies are
never authority, no tokens/codes in query or logs, responses ``no-store``
except cacheable metadata/JWKS); consent is exact ``session`` with CSRF and
step-up ``TOOL_CONNECTOR``.  The configured public base URL is the only issuer
source — the request ``Host`` header is never read.
"""

from __future__ import annotations

import html
import json
import os
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import parse_qs, urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from nx_auth.deps import get_current_user
from nx_auth.mcp_oauth.errors import (
    DPoPError,
    EpochNotReady,
    McpOAuthError,
    OAuthProtocolError,
    StoreUnavailable,
)
from nx_auth.mcp_oauth.flows import OAuthService
from nx_auth.mcp_oauth.metadata import (
    AUTHORIZATION_SERVER_PATH,
    AUTHORIZE_PATH,
    CONSENT_PATH,
    DEVICE_AUTHORIZATION_PATH,
    JWKS_PATH,
    PROTECTED_RESOURCE_MCP_PATH,
    PROTECTED_RESOURCE_PATH,
    REVOKE_PATH,
    TOKEN_PATH,
    metadata_cache_headers,
)
from nx_auth.principal import Principal
from nx_auth.stepup import StepUpAction, require_step_up

MAX_BODY_BYTES = 16 * 1024
NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_SENSITIVE_QUERY_KEYS = frozenset(
    {"code", "token", "access_token", "refresh_token", "device_code", "client_secret"}
)
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
CONSENT_STEP_UP = require_step_up(StepUpAction.TOOL_CONNECTOR)


def remote_enabled_from_env(env: Mapping[str, str] | None = None) -> bool:
    """Read ``MCP_REMOTE_ENABLED``; missing/unknown/anything else is false."""
    values = env if env is not None else os.environ
    raw = values.get("MCP_REMOTE_ENABLED", "")
    return str(raw).strip().lower() in _TRUE_VALUES


def _json_error(
    error: McpOAuthError,
    *,
    extra_headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    if isinstance(error, StoreUnavailable):
        body = {
            "error": "temporarily_unavailable",
            "error_description": "authorization server store unavailable",
        }
        status = 503
    elif isinstance(error, (OAuthProtocolError, DPoPError)):
        body = {"error": error.code, "error_description": error.description}
        status = error.status
    else:
        body = {"error": error.code, "error_description": error.description}
        status = error.status
    headers = dict(NO_STORE_HEADERS)
    if isinstance(error, (OAuthProtocolError, DPoPError)):
        headers.update(error.headers)
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(status_code=status, content=body, headers=headers)


def _no_store_json(content: Any, *, status: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status, content=content, headers=dict(NO_STORE_HEADERS))


def _reject_sensitive_query(request: Request) -> None:
    raw = request.url.query
    if not raw:
        return
    for key in parse_qs(raw, keep_blank_values=True):
        if key in _SENSITIVE_QUERY_KEYS:
            raise OAuthProtocolError(
                "invalid_request", "credentials are forbidden in query", status=400
            )


def _reject_any_query(request: Request) -> None:
    if request.url.query:
        raise OAuthProtocolError(
            "invalid_request", "query parameters are not accepted here", status=400
        )


async def _read_limited_body(request: Request) -> bytes:
    """Enforce MAX_BODY_BYTES before/while streaming (never buffer unbounded)."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            declared_length = int(declared)
        except ValueError as error:
            raise OAuthProtocolError(
                "invalid_request", "invalid Content-Length", status=400
            ) from error
        if declared_length < 0:
            raise OAuthProtocolError("invalid_request", "invalid Content-Length", status=400)
        if declared_length > MAX_BODY_BYTES:
            raise OAuthProtocolError("invalid_request", "request body too large", status=413)
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            raise OAuthProtocolError("invalid_request", "request body too large", status=413)
        chunks.append(chunk)
    return b"".join(chunks)


async def _parse_params(
    request: Request, *, allow_json: bool = True, allow_query: bool = False
) -> dict[str, str]:
    if not allow_query:
        _reject_any_query(request)
    else:
        _reject_sensitive_query(request)
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    body = await _read_limited_body(request)
    if not body:
        return {}
    if content_type == "application/x-www-form-urlencoded":
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as error:
            raise OAuthProtocolError("invalid_request", "body is not UTF-8", status=400) from error
        parsed = parse_qs(text, keep_blank_values=True, strict_parsing=False)
        result: dict[str, str] = {}
        for key, values in parsed.items():
            if len(values) != 1:
                raise OAuthProtocolError(
                    "invalid_request", f"duplicate parameter {key!r}", status=400
                )
            result[key] = values[0]
        return result
    if content_type == "application/json" and allow_json:
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise OAuthProtocolError(
                "invalid_request", "body is not valid JSON", status=400
            ) from error
        if not isinstance(data, dict):
            raise OAuthProtocolError("invalid_request", "body must be a JSON object", status=400)
        result = {}
        for key, value in data.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise OAuthProtocolError(
                    "invalid_request", "JSON OAuth parameters must be strings", status=400
                )
            result[key] = value
        return result
    raise OAuthProtocolError(
        "invalid_request",
        "expected application/x-www-form-urlencoded or application/json body",
        status=415,
    )


def _require_dpop_jkt(request: Request, service: OAuthService, *, url: str) -> str | None:
    if not service.dpop_required:
        return None
    proof = request.headers.get("dpop")
    if not proof:
        raise DPoPError(
            "invalid_dpop_proof",
            "DPoP proof header is required",
            status=401,
            headers={"WWW-Authenticate": 'DPoP algs="ES256"'},
        )
    from nx_auth.mcp_oauth.dpop import verify_dpop_proof

    result = verify_dpop_proof(
        proof,
        method=request.method,
        url=url,
        expected_nonce=service.dpop_nonce,
        now=service.now(),
        replay_store=service.replay,
    )
    return result.jkt


def build_oauth_router(service: OAuthService, *, remote_enabled: bool) -> APIRouter:
    """Build metadata + AS routes; fail-closed unless enabled and epoch-ready.

    Prefer :func:`mount_mcp_oauth` as the only mount path. Direct construction
    requires an explicit ``remote_enabled=True`` and probes the service's
    epoch/revocation/replay readiness before returning any routes.
    """
    if not remote_enabled:
        raise McpOAuthError(
            "remote_disabled",
            "remote MCP OAuth is disabled (MCP_REMOTE_ENABLED=false)",
            status=404,
        )
    service.check_ready()
    router = APIRouter(tags=["mcp-oauth"])

    @router.get(AUTHORIZATION_SERVER_PATH)
    def authorization_server_metadata_route() -> JSONResponse:
        try:
            return JSONResponse(
                status_code=200,
                content=service.authorization_server_metadata(remote_enabled=True),
                headers=metadata_cache_headers(),
            )
        except McpOAuthError as error:
            return _json_error(error)

    @router.get(PROTECTED_RESOURCE_PATH)
    def protected_resource_metadata_root() -> JSONResponse:
        try:
            return JSONResponse(
                status_code=200,
                content=service.protected_resource_metadata(remote_enabled=True),
                headers=metadata_cache_headers(),
            )
        except McpOAuthError as error:
            return _json_error(error)

    @router.get(PROTECTED_RESOURCE_MCP_PATH)
    def protected_resource_metadata_mcp() -> JSONResponse:
        try:
            return JSONResponse(
                status_code=200,
                content=service.protected_resource_metadata(remote_enabled=True),
                headers=metadata_cache_headers(),
            )
        except McpOAuthError as error:
            return _json_error(error)

    @router.get(JWKS_PATH)
    def jwks_route() -> JSONResponse:
        try:
            return JSONResponse(
                status_code=200,
                content=service.jwks(),
                headers=service.jwks_headers(),
            )
        except McpOAuthError as error:
            return _json_error(error)
        except StoreUnavailable as error:
            return _json_error(error)

    @router.get(AUTHORIZE_PATH)
    def authorize_route(request: Request) -> Response:
        try:
            _reject_sensitive_query(request)
            params: dict[str, str] = {}
            for key, values in parse_qs(request.url.query, keep_blank_values=True).items():
                if len(values) != 1:
                    raise OAuthProtocolError(
                        "invalid_request", f"duplicate parameter {key!r}", status=400
                    )
                params[key] = values[0]
            validated = service.validate_authorization_request(params)
            query = urlencode(
                {
                    "response_type": "code",
                    "client_id": validated.client_id,
                    "redirect_uri": validated.redirect_uri,
                    "state": validated.state,
                    "scope": " ".join(validated.scope),
                    "resource": validated.resource,
                    "code_challenge": validated.code_challenge,
                    "code_challenge_method": validated.code_challenge_method,
                }
            )
            return RedirectResponse(
                url=f"{service.issuer}{CONSENT_PATH}?{query}",
                status_code=302,
                headers=dict(NO_STORE_HEADERS),
            )
        except McpOAuthError as error:
            return _json_error(error)

    @router.post(TOKEN_PATH)
    async def token_route(request: Request) -> JSONResponse:
        try:
            service.rate_limit_public("token", request.client.host if request.client else None)
            params = await _parse_params(request, allow_json=True)
            grant_type = params.get("grant_type", "")
            client_id = params.get("client_id", "")
            token_endpoint_url = f"{service.issuer}{TOKEN_PATH}"
            dpop_jkt = _require_dpop_jkt(request, service, url=token_endpoint_url)
            if grant_type == "authorization_code":
                pair = service.exchange_authorization_code(
                    code=params.get("code", ""),
                    client_id=client_id,
                    redirect_uri=params.get("redirect_uri", ""),
                    code_verifier=params.get("code_verifier", ""),
                    iss=params.get("iss"),
                    dpop_jkt=dpop_jkt,
                )
            elif grant_type == "refresh_token":
                pair = service.refresh(
                    refresh_token=params.get("refresh_token", ""),
                    client_id=client_id,
                    dpop_jkt=dpop_jkt,
                )
            elif grant_type == "urn:ietf:params:oauth:grant-type:device_code":
                pair = service.poll_device_token(
                    device_code=params.get("device_code", ""),
                    client_id=client_id,
                    dpop_jkt=dpop_jkt,
                )
            else:
                raise OAuthProtocolError(
                    "unsupported_grant_type",
                    "unsupported grant_type",
                    status=400,
                )
            return _no_store_json(pair.response_body())
        except StoreUnavailable as error:
            return _json_error(error)
        except McpOAuthError as error:
            return _json_error(error)

    @router.post(DEVICE_AUTHORIZATION_PATH)
    async def device_authorization_route(request: Request) -> JSONResponse:
        try:
            service.rate_limit_public(
                "device_authorization", request.client.host if request.client else None
            )
            params = await _parse_params(request, allow_json=True)
            authorization = service.start_device_authorization(
                client_id=params.get("client_id", ""),
                scope=params.get("scope", ""),
                resource=params.get("resource"),
            )
            return _no_store_json(authorization.response_body())
        except StoreUnavailable as error:
            return _json_error(error)
        except McpOAuthError as error:
            return _json_error(error)

    @router.post(REVOKE_PATH)
    async def revoke_route(request: Request) -> JSONResponse:
        try:
            service.rate_limit_public("revoke", request.client.host if request.client else None)
            params = await _parse_params(request, allow_json=True)
            service.revoke(
                token=params.get("token", ""),
                client_id=params.get("client_id") or None,
                token_type_hint=params.get("token_type_hint") or None,
            )
            return _no_store_json({})
        except StoreUnavailable as error:
            return _json_error(error)
        except McpOAuthError as error:
            return _json_error(error)

    @router.get(CONSENT_PATH)
    def consent_get(
        request: Request,
        principal: Principal = Depends(get_current_user),
    ) -> Response:
        del principal
        try:
            _reject_sensitive_query(request)
            query = {
                key: values[0]
                for key, values in parse_qs(request.url.query, keep_blank_values=True).items()
                if values
            }
            preview: dict[str, Any] | None = None
            if query.get("user_code"):
                device_preview = service.preview_device_consent(query["user_code"])
                preview = {
                    "kind": "device",
                    "client_id": device_preview.client_id,
                    "client_name": device_preview.client_name,
                    "scope": list(device_preview.scope),
                    "resource": device_preview.resource,
                    "status": device_preview.status,
                    "expires_at": device_preview.expires_at.isoformat(),
                }
            elif "client_id" in query:
                validated = service.validate_authorization_request(query)
                client = service.clients.get_client(validated.client_id)
                preview = {
                    "kind": "authorization",
                    "client_id": validated.client_id,
                    "client_name": client.name if client else validated.client_id,
                    "scope": list(validated.scope),
                    "resource": validated.resource,
                }
            body = {
                "consent": True,
                "preview": preview,
                "instructions": "POST user_code and decision (approve|deny) to this endpoint.",
            }
            accept = request.headers.get("accept", "")
            if "application/json" in accept:
                return _no_store_json(body)
            preview_html = ""
            if preview is not None:
                preview_html = (
                    "<p>Only approve if you started this connection. Check the "
                    "client name and requested scope.</p>"
                    f"<p>Client: {html.escape(str(preview['client_name']))}</p>"
                    f"<p>Scope: {html.escape(' '.join(preview['scope']))}</p>"
                )
            return HTMLResponse(
                status_code=200,
                content=(
                    "<!doctype html><html><body><h1>Authorize MCP client</h1>"
                    f"{preview_html}"
                    "<form method='post'>"
                    "<label>User code <input name='user_code'></label>"
                    "<button name='decision' value='approve'>Approve</button>"
                    "<button name='decision' value='deny'>Deny</button>"
                    "</form></body></html>"
                ),
                headers=dict(NO_STORE_HEADERS),
            )
        except StoreUnavailable as error:
            return _json_error(error)
        except McpOAuthError as error:
            return _json_error(error)

    @router.post(CONSENT_PATH)
    async def consent_post(
        request: Request,
        principal: Principal = Depends(CONSENT_STEP_UP),
    ) -> JSONResponse:
        try:
            params = await _parse_params(request, allow_json=True)
            decision = params.get("decision", "")
            if decision not in ("approve", "deny"):
                raise OAuthProtocolError(
                    "invalid_request", "decision must be approve or deny", status=400
                )
            approve = decision == "approve"
            if params.get("user_code"):
                record = service.decide_device_consent(
                    params["user_code"],
                    user_id=principal.user_id,
                    approve=approve,
                )
                return _no_store_json(
                    {
                        "status": record.status,
                        "client_id": record.client_id,
                        "scope": list(record.scope),
                    }
                )
            if "client_id" in params and "redirect_uri" in params:
                validated = service.validate_authorization_request(params)
                if not approve:
                    raise OAuthProtocolError("access_denied", "authorization denied", status=403)
                issued = service.issue_authorization_code(validated, user_id=principal.user_id)
                return _no_store_json(
                    {
                        "code": issued.code,
                        "state": issued.state,
                        "iss": issued.issuer,
                        "redirect_uri": issued.redirect_uri,
                        "scope": list(issued.scope),
                        "resource": issued.resource,
                    }
                )
            raise OAuthProtocolError(
                "invalid_request", "user_code or authorization request is required", status=400
            )
        except StoreUnavailable as error:
            return _json_error(error)
        except McpOAuthError as error:
            return _json_error(error)

    return router


def mcp_oauth_route_rules(*, remote_enabled: bool = False) -> tuple[dict[str, str], ...]:
    """Route-class declarations for the module's public/session surface."""
    if not remote_enabled:
        return ()
    rules: list[dict[str, str]] = [
        {"match": "exact", "path": AUTHORIZATION_SERVER_PATH, "route_class": "public"},
        {"match": "exact", "path": PROTECTED_RESOURCE_PATH, "route_class": "public"},
        {"match": "exact", "path": PROTECTED_RESOURCE_MCP_PATH, "route_class": "public"},
        {"match": "exact", "path": AUTHORIZE_PATH, "route_class": "public"},
        {"match": "exact", "path": TOKEN_PATH, "route_class": "public"},
        {"match": "exact", "path": DEVICE_AUTHORIZATION_PATH, "route_class": "public"},
        {"match": "exact", "path": REVOKE_PATH, "route_class": "public"},
        {"match": "exact", "path": JWKS_PATH, "route_class": "public"},
        {"match": "exact", "path": CONSENT_PATH, "route_class": "session"},
    ]
    return tuple(rules)


def mount_mcp_oauth(
    app: Any,
    *,
    service: OAuthService,
    remote_enabled: bool | None = None,
) -> bool:
    """Mount OAuth routes only when remote is explicitly enabled; else 404."""
    enabled = remote_enabled_from_env() if remote_enabled is None else bool(remote_enabled)
    if not enabled:
        return False
    try:
        app.include_router(build_oauth_router(service, remote_enabled=True))
    except StoreUnavailable as error:
        raise EpochNotReady(str(error)) from error
    return True


def protected_resource_challenge(
    service: OAuthService,
    *,
    scope: Sequence[str] | str | None = None,
    error: str | None = None,
    error_description: str | None = None,
) -> dict[str, str]:
    from nx_auth.mcp_oauth.metadata import www_authenticate_header

    return {
        "WWW-Authenticate": www_authenticate_header(
            service.issuer,
            scope=scope,
            error=error,
            error_description=error_description,
            dpop_required=service.dpop_required,
        )
    }


__all__ = [
    "MAX_BODY_BYTES",
    "NO_STORE_HEADERS",
    "build_oauth_router",
    "mcp_oauth_route_rules",
    "mount_mcp_oauth",
    "protected_resource_challenge",
    "remote_enabled_from_env",
]
