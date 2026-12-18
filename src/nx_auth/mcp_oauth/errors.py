"""Closed error vocabulary for the native-device/MCP OAuth module."""

from __future__ import annotations


class McpOAuthError(Exception):
    """Base error with a closed, log-safe code."""

    def __init__(self, code: str, description: str = "", *, status: int = 400) -> None:
        self.code = code
        self.description = description or code.replace("_", " ")
        self.status = status
        super().__init__(f"{code}: {self.description}")


class StoreUnavailable(McpOAuthError):
    """A store outage/denial — callers must fail closed (503/deny)."""

    def __init__(self, detail: str = "store unavailable") -> None:
        super().__init__("store_unavailable", detail, status=503)


class EpochNotReady(StoreUnavailable):
    """Epoch store missing/uninitialized/mismatched — fail closed before serving."""

    def __init__(self, detail: str = "epoch store not ready") -> None:
        super().__init__(detail)


class McpSigningKeyError(McpOAuthError):
    """Missing, malformed, weak or duplicate MCP signing key material."""

    def __init__(self, code: str, description: str = "") -> None:
        super().__init__(code, description, status=500)


class McpTokenError(McpOAuthError):
    """Invalid/expired/unknown-key/m/intended MCP access token (maps to 401)."""

    def __init__(self, code: str, description: str = "", *, status: int = 401) -> None:
        super().__init__(code, description, status=status)


class OAuthProtocolError(McpOAuthError):
    """An RFC 6749/8628 token-endpoint error."""

    def __init__(
        self,
        error: str,
        description: str = "",
        *,
        status: int = 400,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(error, description, status=status)
        self.error = error
        self.headers = headers or {}


class DynamicClientRegistrationDisabled(McpOAuthError):
    """DCR is off; only allowlisted clients and guarded CIMD hooks resolve."""

    def __init__(self) -> None:
        super().__init__(
            "registration_disabled",
            "dynamic client registration is disabled",
            status=403,
        )


class DPoPError(McpOAuthError):
    """RFC 9449 DPoP proof rejection (decision layer; default off)."""

    def __init__(
        self,
        code: str,
        description: str = "",
        *,
        status: int = 401,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(code, description, status=status)
        self.headers = headers or {}


__all__ = [
    "DPoPError",
    "DynamicClientRegistrationDisabled",
    "EpochNotReady",
    "McpOAuthError",
    "McpSigningKeyError",
    "McpTokenError",
    "OAuthProtocolError",
    "StoreUnavailable",
]
