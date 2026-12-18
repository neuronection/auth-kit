"""RFC 8414 / RFC 9728 metadata for the native-device/MCP OAuth server.

All issuer/resource values come from the configured public base URL (passed
by the product from its resolved public base, never from the request Host).
Remote authorization-server routes and metadata are unmounted and
default-off (``MCP_REMOTE_ENABLED=false``) until the H0.4 gates clear.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

from nx_auth.mcp_oauth.errors import McpOAuthError
from nx_auth.mcp_oauth.tokens import (
    canonical_resource,
    normalize_issuer,
)

AUTHORIZATION_SERVER_PATH = "/.well-known/oauth-authorization-server"
PROTECTED_RESOURCE_PATH = "/.well-known/oauth-protected-resource"
PROTECTED_RESOURCE_MCP_PATH = "/.well-known/oauth-protected-resource/api/v1/mcp-server"
METADATA_CACHE_CONTROL = "public, max-age=300"
AUTHORIZE_PATH = "/api/v1/oauth/authorize"
TOKEN_PATH = "/api/v1/oauth/token"
REVOKE_PATH = "/api/v1/oauth/revoke"
DEVICE_AUTHORIZATION_PATH = "/api/v1/oauth/device_authorization"
JWKS_PATH = "/api/v1/oauth/jwks.json"
CONSENT_PATH = "/api/v1/oauth/consent"


def _require_remote(remote_enabled: bool) -> None:
    if not remote_enabled:
        raise McpOAuthError(
            "remote_disabled",
            "remote MCP OAuth is disabled (MCP_REMOTE_ENABLED=false)",
            status=404,
        )


def authorization_server_metadata(
    public_base_url: str,
    *,
    scopes_supported: Sequence[str] = (),
    dpop_required: bool = False,
    remote_enabled: bool = False,
) -> dict[str, Any]:
    """RFC 8414 authorization-server metadata (no DPoP claim unless enabled)."""
    _require_remote(remote_enabled)
    issuer = normalize_issuer(public_base_url)
    metadata: dict[str, Any] = {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}{AUTHORIZE_PATH}",
        "token_endpoint": f"{issuer}{TOKEN_PATH}",
        "revocation_endpoint": f"{issuer}{REVOKE_PATH}",
        "device_authorization_endpoint": f"{issuer}{DEVICE_AUTHORIZATION_PATH}",
        "jwks_uri": f"{issuer}{JWKS_PATH}",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
        ],
        "token_endpoint_auth_methods_supported": ["none"],
        "revocation_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": True,
        "scopes_supported": list(scopes_supported),
    }
    if dpop_required:
        metadata["dpop_signing_alg_values_supported"] = ["ES256"]
    # DCR is deliberately off: no registration_endpoint is advertised.
    return metadata


def protected_resource_metadata(
    public_base_url: str,
    *,
    scopes_supported: Sequence[str] = (),
    remote_enabled: bool = False,
) -> dict[str, Any]:
    """RFC 9728 protected-resource metadata for canonical ``/api/v1/mcp-server``."""
    _require_remote(remote_enabled)
    issuer = normalize_issuer(public_base_url)
    resource = canonical_resource(issuer)
    return {
        "resource": resource,
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": list(scopes_supported),
        "resource_name": "MCP server",
    }


def protected_resource_metadata_for_path(
    path: str,
    public_base_url: str,
    *,
    scopes_supported: Sequence[str] = (),
    remote_enabled: bool = False,
) -> dict[str, Any]:
    """Return PRM for the root or path-inserted well-known path; else 404."""
    normalized = path.rstrip("/") or "/"
    if normalized not in (PROTECTED_RESOURCE_PATH, PROTECTED_RESOURCE_MCP_PATH):
        raise McpOAuthError("not_found", "unknown protected-resource metadata path", status=404)
    return protected_resource_metadata(
        public_base_url,
        scopes_supported=scopes_supported,
        remote_enabled=remote_enabled,
    )


def resource_metadata_url(public_base_url: str) -> str:
    issuer = normalize_issuer(public_base_url)
    return f"{issuer}{PROTECTED_RESOURCE_MCP_PATH}"


def _header_safe(value: str, *, quotes_to_single: bool = True) -> str:
    """Strip CR/LF/control chars and quote/backslash escapes from header text."""
    out: list[str] = []
    for character in value:
        code = ord(character)
        if code < 0x20 or code == 0x7F:
            out.append(" ")
        elif character == '"':
            out.append("'" if quotes_to_single else "")
        elif character == "\\":
            continue
        else:
            out.append(character)
    return "".join(out)


def www_authenticate_header(
    public_base_url: str,
    *,
    scope: Sequence[str] | str | None = None,
    error: str | None = None,
    error_description: str | None = None,
    dpop_required: bool = False,
) -> str:
    """401 ``WWW-Authenticate`` challenge with resource_metadata and scope."""
    scheme = "DPoP" if dpop_required else "Bearer"
    params: list[str] = []
    if dpop_required:
        params.append('algs="ES256"')
    url = resource_metadata_url(public_base_url).replace('"', "%22")
    params.append(f'resource_metadata="{url}"')
    if scope:
        scope_text = scope if isinstance(scope, str) else " ".join(scope)
        if scope_text:
            safe_scope = _header_safe(scope_text, quotes_to_single=False)
            params.append(f'scope="{safe_scope}"')
    if error:
        safe_error = quote(_header_safe(error, quotes_to_single=False), safe="")
        params.append(f'error="{safe_error}"')
    if error_description:
        safe_description = _header_safe(error_description)
        params.append(f'error_description="{safe_description}"')
    return f"{scheme} " + ", ".join(params)


def metadata_cache_headers() -> dict[str, str]:
    return {"Cache-Control": METADATA_CACHE_CONTROL}


__all__ = [
    "AUTHORIZATION_SERVER_PATH",
    "AUTHORIZE_PATH",
    "CONSENT_PATH",
    "DEVICE_AUTHORIZATION_PATH",
    "JWKS_PATH",
    "METADATA_CACHE_CONTROL",
    "PROTECTED_RESOURCE_MCP_PATH",
    "PROTECTED_RESOURCE_PATH",
    "REVOKE_PATH",
    "TOKEN_PATH",
    "authorization_server_metadata",
    "metadata_cache_headers",
    "protected_resource_metadata",
    "protected_resource_metadata_for_path",
    "resource_metadata_url",
    "www_authenticate_header",
]
