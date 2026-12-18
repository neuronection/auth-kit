"""Authorization-code+PKCE, device grant, refresh families and revocation.

Authlib 1.9.5 supplies the PKCE S256 primitive and RFC 8628 error vocabulary;
joserfc signs/verifies the MCP access JWT; product-owned stores implement the
atomic protocol in :mod:`nx_auth.mcp_oauth.store`.
"""

from __future__ import annotations

import hmac
import re
import secrets
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

try:
    from authlib.oauth2.rfc7636.challenge import (  # type: ignore[import-untyped]
        create_s256_code_challenge,
    )
    from authlib.oauth2.rfc8628 import (  # type: ignore[import-untyped]
        DEVICE_CODE_GRANT_TYPE,
    )
except ImportError as exc:  # pragma: no cover - base install without extra
    raise ImportError(
        "nx_auth.mcp_oauth requires the optional native-oauth extra: "
        "pip install 'neuronection-auth-kit[native-oauth]'"
    ) from exc

from nx_auth.mcp_oauth.errors import (
    McpOAuthError,
    OAuthProtocolError,
    StoreUnavailable,
)
from nx_auth.mcp_oauth.keys import McpSigningKeys
from nx_auth.mcp_oauth.metadata import (
    CONSENT_PATH,
    authorization_server_metadata,
    protected_resource_metadata,
)
from nx_auth.mcp_oauth.store import (
    AllowlistedClientRegistry,
    AuthCodeRecord,
    AuthCodeStore,
    DeviceCodeRecord,
    DeviceCodeStore,
    EpochStore,
    OAuthClientGrantStore,
    OAuthClientRecord,
    RefreshFamilyRecord,
    RefreshFamilyStore,
    ReplayStore,
    RevocationStore,
    hash_secret,
    new_refresh_family,
)
from nx_auth.mcp_oauth.tokens import (
    DEFAULT_ACCESS_TTL_SECONDS,
    MAX_ACCESS_TTL_SECONDS,
    VerifiedMcpAccessToken,
    canonical_resource,
    mint_mcp_access_token,
    new_refresh_token,
    normalize_issuer,
    parse_scope,
    refresh_token_hash,
    scope_string,
    verify_mcp_access_token,
)
from nx_auth.ratelimit import RateLimiter

AUTH_CODE_TTL_SECONDS = 300
DEVICE_CODE_TTL_SECONDS = 600
DEVICE_INTERVAL_SECONDS = 5
MAX_REFRESH_ABSOLUTE_DAYS = 30
AUTHORIZATION_CODE_GRANT = "authorization_code"
REFRESH_TOKEN_GRANT = "refresh_token"
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_USER_CODE_LENGTH = 12
_LOOPBACK_IPS = frozenset({"127.0.0.1", "::1"})


def _utcnow(now: datetime | None = None) -> datetime:
    return now if now is not None else datetime.now(UTC)


# ---------------------------------------------------------------------------
# PKCE S256 (Authlib) and exact loopback redirects
# ---------------------------------------------------------------------------


def new_pkce_verifier() -> str:
    verifier = secrets.token_urlsafe(48)
    if not _PKCE_VERIFIER_RE.fullmatch(verifier):  # pragma: no cover
        raise RuntimeError("generated PKCE verifier failed RFC 7636 §4.1")
    return verifier


def pkce_s256_challenge(verifier: str) -> str:
    """S256 challenge from Authlib's RFC 7636 implementation."""
    if not isinstance(verifier, str) or not _PKCE_VERIFIER_RE.fullmatch(verifier):
        raise ValueError("PKCE verifier must be 43-128 chars of [A-Za-z0-9-._~] (RFC 7636 §4.1)")
    challenge = str(create_s256_code_challenge(verifier))
    if not _PKCE_CHALLENGE_RE.fullmatch(challenge):  # pragma: no cover
        raise RuntimeError("S256 challenge failed RFC 7636 format")
    return challenge


def validate_pkce_challenge(challenge: str, method: str) -> None:
    if method != "S256":
        raise OAuthProtocolError(
            "invalid_request", "PKCE code_challenge_method must be S256", status=400
        )
    if not isinstance(challenge, str) or not _PKCE_CHALLENGE_RE.fullmatch(challenge):
        raise OAuthProtocolError("invalid_request", "invalid PKCE S256 code_challenge", status=400)


def verify_pkce(verifier: str, challenge: str, method: str) -> bool:
    if method != "S256":
        return False
    if not isinstance(verifier, str) or not _PKCE_VERIFIER_RE.fullmatch(verifier):
        return False
    if not isinstance(challenge, str) or not challenge:
        return False
    try:
        expected = pkce_s256_challenge(verifier)
    except ValueError:
        return False
    return hmac.compare_digest(expected, challenge)


def validate_loopback_redirect_uri(uri: str) -> None:
    """Exact loopback redirect: 127.0.0.1 or [::1], never localhost."""
    if not isinstance(uri, str) or not uri or uri != uri.strip():
        raise OAuthProtocolError("invalid_request", "redirect_uri is required", status=400)
    if any(character in uri for character in "\r\n\t "):
        raise OAuthProtocolError("invalid_request", "redirect_uri contains whitespace", status=400)
    try:
        parts = urlsplit(uri)
    except ValueError as error:
        raise OAuthProtocolError(
            "invalid_request", "redirect_uri is malformed", status=400
        ) from error
    if parts.scheme.lower() not in ("http", "https"):
        raise OAuthProtocolError(
            "invalid_request", "redirect_uri must use http/https loopback", status=400
        )
    if parts.username is not None or parts.password is not None:
        raise OAuthProtocolError(
            "invalid_request", "redirect_uri must not carry userinfo", status=400
        )
    if parts.fragment:
        raise OAuthProtocolError(
            "invalid_request", "redirect_uri must not carry a fragment", status=400
        )
    if parts.query:
        raise OAuthProtocolError(
            "invalid_request", "redirect_uri must not carry a query", status=400
        )
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as error:
        raise OAuthProtocolError(
            "invalid_request", "redirect_uri port is invalid", status=400
        ) from error
    if hostname is None or hostname.lower() not in _LOOPBACK_IPS:
        raise OAuthProtocolError(
            "invalid_request",
            "redirect_uri host must be an exact loopback literal (127.0.0.1 or [::1])",
            status=400,
        )
    if port is not None and not 1 <= port <= 65535:
        raise OAuthProtocolError("invalid_request", "redirect_uri port is invalid", status=400)
    if hostname == "::1" and not parts.netloc.startswith("["):
        raise OAuthProtocolError(
            "invalid_request", "redirect_uri IPv6 host must be bracketed", status=400
        )
    if not parts.path.startswith("/") and parts.path:
        raise OAuthProtocolError(
            "invalid_request", "redirect_uri path must be absolute", status=400
        )


def generate_user_code() -> str:
    raw = "".join(secrets.choice(_USER_CODE_ALPHABET) for _ in range(_USER_CODE_LENGTH))
    return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}"


def normalize_user_code(value: str) -> str:
    if not isinstance(value, str):
        return ""
    return value.replace("-", "").replace(" ", "").strip().upper()


def user_code_hash(value: str) -> str:
    return hash_secret(normalize_user_code(value))


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthorizationRequest:
    client_id: str
    redirect_uri: str
    state: str
    scope: tuple[str, ...]
    resource: str
    code_challenge: str
    code_challenge_method: str
    issuer: str


@dataclass(frozen=True)
class AuthorizationCodeIssued:
    code: str
    state: str
    issuer: str
    redirect_uri: str
    scope: tuple[str, ...]
    resource: str
    expires_at: datetime


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int
    scope: str
    resource: str
    issuer: str
    family_id: str
    issued_at: datetime
    expires_at: datetime
    access_claims: dict[str, Any]

    def response_body(self) -> dict[str, Any]:
        return {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "refresh_token": self.refresh_token,
            "scope": self.scope,
            "resource": self.resource,
        }


@dataclass(frozen=True)
class DeviceAuthorization:
    device_code: str
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int

    def response_body(self) -> dict[str, Any]:
        return {
            "device_code": self.device_code,
            "user_code": self.user_code,
            "verification_uri": self.verification_uri,
            "expires_in": self.expires_in,
            "interval": self.interval,
        }


@dataclass(frozen=True)
class ConsentPreview:
    client_id: str
    client_name: str
    scope: tuple[str, ...]
    resource: str
    status: str
    expires_at: datetime


# ---------------------------------------------------------------------------
# OAuth server service
# ---------------------------------------------------------------------------


class OAuthService:
    """Testable native-device/MCP OAuth core over injected store protocols."""

    def __init__(
        self,
        *,
        issuer: str,
        clients: OAuthClientGrantStore,
        auth_codes: AuthCodeStore,
        device_codes: DeviceCodeStore,
        refresh_families: RefreshFamilyStore,
        replay: ReplayStore,
        epochs: EpochStore,
        revocations: RevocationStore,
        keys: McpSigningKeys,
        allowed_scopes: Sequence[str],
        access_ttl_seconds: int = DEFAULT_ACCESS_TTL_SECONDS,
        refresh_rolling_days: int = 30,
        refresh_absolute_days: int = 30,
        auth_code_ttl_seconds: int = AUTH_CODE_TTL_SECONDS,
        device_code_ttl_seconds: int = DEVICE_CODE_TTL_SECONDS,
        device_interval_seconds: int = DEVICE_INTERVAL_SECONDS,
        dpop_required: bool = False,
        dpop_nonce: str | None = None,
        binding_resolver: Callable[[str, str, tuple[str, ...]], str] | None = None,
        clock: Callable[[], datetime] | None = None,
        device_rate_per_minute: int = 20,
        token_rate_per_minute: int = 120,
        consent_rate_per_minute: int = 10,
        public_rate_per_minute: int = 300,
        rate_limit_hook: Callable[[str, str], tuple[bool, int]] | None = None,
    ) -> None:
        self.issuer = normalize_issuer(issuer)
        self.resource = canonical_resource(self.issuer)
        self.clients = clients
        self.auth_codes = auth_codes
        self.device_codes = device_codes
        self.refresh_families = refresh_families
        self.replay = replay
        self.epochs = epochs
        self.revocations = revocations
        self.keys = keys
        self.allowed_scopes = parse_allowed_scopes(allowed_scopes)
        if not 1 <= access_ttl_seconds <= MAX_ACCESS_TTL_SECONDS:
            raise ValueError(f"access_ttl_seconds must be 1..{MAX_ACCESS_TTL_SECONDS}")
        if (
            refresh_absolute_days > MAX_REFRESH_ABSOLUTE_DAYS
            or refresh_rolling_days > refresh_absolute_days
            or refresh_rolling_days < 1
        ):
            raise ValueError("refresh caps must satisfy 1 <= rolling <= absolute <= 30 days")
        if not 1 <= auth_code_ttl_seconds <= AUTH_CODE_TTL_SECONDS:
            raise ValueError("auth_code_ttl_seconds must be 1..300 (one-shot ≤5 min)")
        if device_code_ttl_seconds < 1 or device_interval_seconds < 1:
            raise ValueError("device TTL/interval must be positive")
        self.access_ttl_seconds = access_ttl_seconds
        self.refresh_rolling_days = refresh_rolling_days
        self.refresh_absolute_days = refresh_absolute_days
        self.auth_code_ttl_seconds = auth_code_ttl_seconds
        self.device_code_ttl_seconds = device_code_ttl_seconds
        self.device_interval_seconds = device_interval_seconds
        self.dpop_required = bool(dpop_required)
        self.dpop_nonce = dpop_nonce
        self.binding_resolver = binding_resolver
        self._clock = clock or (lambda: datetime.now(UTC))
        self._device_limiter = RateLimiter(per_minute=device_rate_per_minute)
        self._token_limiter = RateLimiter(per_minute=token_rate_per_minute)
        self._consent_limiter = RateLimiter(per_minute=consent_rate_per_minute)
        self._public_limiter = RateLimiter(per_minute=public_rate_per_minute)
        self.rate_limit_hook = rate_limit_hook
        self._lock = threading.Lock()

    # -- helpers ---------------------------------------------------------

    def now(self) -> datetime:
        return _utcnow(self._clock())

    def check_ready(self) -> int:
        """Fail-closed boot/serve check: epoch, revocation and replay stores."""
        epoch = self._current_epoch()
        try:
            self.revocations.is_epoch_revoked(epoch)
            self.replay.is_claimed("epoch-probe", f"epoch-{epoch}")
        except StoreUnavailable:
            raise
        except Exception as error:
            raise StoreUnavailable(f"boot store probe unavailable: {error}") from error
        return epoch

    def _rate_limit(self, limiter: RateLimiter, key: str, *, bucket: str = "oauth") -> None:
        if self.rate_limit_hook is not None:
            allowed, retry = self.rate_limit_hook(bucket, key)
        else:
            allowed, retry = limiter.allow(key)
        if not allowed:
            raise OAuthProtocolError(
                "too_many_requests",
                "rate limit exceeded",
                status=429,
                headers={"Retry-After": str(retry)},
            )

    def rate_limit_public(self, endpoint: str, client_host: str | None) -> None:
        """Per-IP gate for public OAuth endpoints before body parsing."""
        host = (client_host or "unknown").strip()[:128] or "unknown"
        self._rate_limit(
            self._public_limiter,
            f"public:{endpoint}:{host}",
            bucket="public",
        )

    @staticmethod
    def _validate_client_id_shape(client_id: str) -> None:
        if (
            not isinstance(client_id, str)
            or not client_id
            or len(client_id) > 512
            or any(
                ord(character) < 0x20 or ord(character) == 0x7F or character.isspace()
                for character in client_id
            )
        ):
            raise OAuthProtocolError("invalid_client", "invalid client_id", status=400)

    def _current_epoch(self) -> int:
        try:
            return int(self.epochs.current_epoch())
        except StoreUnavailable:
            raise
        except Exception as error:
            raise StoreUnavailable(f"epoch store unavailable: {error}") from error

    def _default_binding(self, user_id: str, client_id: str, scope: tuple[str, ...]) -> str:
        if self.binding_resolver is not None:
            binding = str(self.binding_resolver(user_id, client_id, scope))
            if not binding:
                raise OAuthProtocolError(
                    "invalid_binding", "binding resolver returned empty", status=400
                )
            return binding
        return f"binding:{user_id}:{client_id}"

    def _check_client(self, client_id: str) -> OAuthClientRecord:
        self._validate_client_id_shape(client_id)
        try:
            client = self.clients.get_client(client_id)
        except StoreUnavailable:
            raise
        except Exception as error:
            raise StoreUnavailable(f"client store unavailable: {error}") from error
        if client is None or not client.enabled:
            raise OAuthProtocolError("invalid_client", "unknown or disabled client", status=400)
        return client

    @staticmethod
    def _require_grant(client: OAuthClientRecord, grant_type: str) -> None:
        if grant_type not in client.grant_types:
            raise OAuthProtocolError(
                "unauthorized_client",
                f"client is not allowed grant {grant_type}",
                status=400,
            )

    def _check_scope(self, client: OAuthClientRecord, scope: str) -> tuple[str, ...]:
        try:
            scopes = parse_scope(scope, allowed=self.allowed_scopes)
        except ValueError as error:
            raise OAuthProtocolError("invalid_scope", str(error), status=400) from error
        client_scopes = set(client.scopes)
        disallowed = [item for item in scopes if item not in client_scopes]
        if disallowed:
            raise OAuthProtocolError(
                "invalid_scope",
                f"scope(s) not allowed for client: {', '.join(disallowed)}",
                status=400,
            )
        return scopes

    def _check_resource(self, resource: str | None) -> str:
        if resource is None or resource == "":
            return self.resource
        if resource != self.resource:
            raise OAuthProtocolError(
                "invalid_target",
                "resource does not match canonical MCP resource",
                status=400,
            )
        return resource

    def _check_redirect(self, client: OAuthClientRecord, redirect_uri: str) -> None:
        validate_loopback_redirect_uri(redirect_uri)
        if redirect_uri not in client.redirect_uris:
            raise OAuthProtocolError(
                "invalid_request", "redirect_uri is not registered for this client", status=400
            )

    def _issue_tokens(
        self,
        *,
        user_id: str,
        client_id: str,
        binding_id: str,
        scope: tuple[str, ...],
        resource: str,
        now: datetime,
        dpop_jkt: str | None = None,
    ) -> TokenPair:
        epoch = self._current_epoch()
        if self.revocations.is_epoch_revoked(epoch):
            raise OAuthProtocolError("invalid_grant", "issuer epoch revoked", status=400)
        if self.revocations.is_revoked("binding", binding_id):
            raise OAuthProtocolError("invalid_grant", "binding revoked", status=400)
        access_token, claims = mint_mcp_access_token(
            self.keys,
            issuer=self.issuer,
            subject=user_id,
            binding_id=binding_id,
            client_id=client_id,
            scope=scope,
            allowed_scopes=self.allowed_scopes,
            resource=resource,
            ttl_seconds=self.access_ttl_seconds,
            cnf_jkt=dpop_jkt,
            epoch=epoch,
            now=now,
        )
        refresh_token = new_refresh_token()
        family = new_refresh_family(
            user_id=user_id,
            client_id=client_id,
            binding_id=binding_id,
            scope=scope,
            resource=resource,
            issuer=self.issuer,
            token=refresh_token,
            epoch=epoch,
            now=now,
            rolling_days=self.refresh_rolling_days,
            absolute_days=self.refresh_absolute_days,
            dpop_jkt=dpop_jkt,
        )
        self.refresh_families.create(family)
        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="DPoP" if dpop_jkt else "Bearer",
            expires_in=self.access_ttl_seconds,
            scope=scope_string(scope),
            resource=resource,
            issuer=self.issuer,
            family_id=family.family_id,
            issued_at=now,
            expires_at=now + timedelta(seconds=self.access_ttl_seconds),
            access_claims=claims,
        )

    # -- metadata / JWKS -------------------------------------------------

    def authorization_server_metadata(self, *, remote_enabled: bool = False) -> dict[str, Any]:
        return authorization_server_metadata(
            self.issuer,
            scopes_supported=self.allowed_scopes,
            dpop_required=self.dpop_required,
            remote_enabled=remote_enabled,
        )

    def protected_resource_metadata(self, *, remote_enabled: bool = False) -> dict[str, Any]:
        return protected_resource_metadata(
            self.issuer,
            scopes_supported=self.allowed_scopes,
            remote_enabled=remote_enabled,
        )

    def jwks(self, *, now: datetime | None = None) -> dict[str, Any]:
        return self.keys.public_jwks(now=now if now is not None else self.now())

    def jwks_headers(self) -> dict[str, str]:
        return dict(self.keys.jwks_headers)

    # -- authorization code + PKCE --------------------------------------

    def validate_authorization_request(self, params: Mapping[str, str]) -> AuthorizationRequest:
        if params.get("response_type") != "code":
            raise OAuthProtocolError(
                "unsupported_response_type", "response_type must be code", status=400
            )
        client = self._check_client(str(params.get("client_id", "")))
        self._require_grant(client, AUTHORIZATION_CODE_GRANT)
        redirect_uri = str(params.get("redirect_uri", ""))
        self._check_redirect(client, redirect_uri)
        state = params.get("state")
        if not isinstance(state, str) or not state.strip() or len(state) > 512:
            raise OAuthProtocolError("invalid_request", "state is required", status=400)
        if "code" in params or "access_token" in params:
            raise OAuthProtocolError(
                "invalid_request", "unexpected credential parameter", status=400
            )
        code_challenge = params.get("code_challenge")
        method = params.get("code_challenge_method", "")
        if not isinstance(code_challenge, str):
            raise OAuthProtocolError("invalid_request", "code_challenge is required", status=400)
        validate_pkce_challenge(code_challenge, method)
        scopes = self._check_scope(client, str(params.get("scope", "")))
        resource = self._check_resource(params.get("resource"))
        return AuthorizationRequest(
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            state=state,
            scope=scopes,
            resource=resource,
            code_challenge=code_challenge,
            code_challenge_method=method,
            issuer=self.issuer,
        )

    def issue_authorization_code(
        self,
        request: AuthorizationRequest,
        *,
        user_id: str,
        binding_id: str | None = None,
        now: datetime | None = None,
    ) -> AuthorizationCodeIssued:
        if not isinstance(user_id, str) or not user_id:
            raise OAuthProtocolError(
                "invalid_request", "authenticated user is required", status=400
            )
        moment = now if now is not None else self.now()
        epoch = self._current_epoch()
        code = secrets.token_urlsafe(32)
        binding = binding_id or self._default_binding(user_id, request.client_id, request.scope)
        record = AuthCodeRecord(
            code_hash=hash_secret(code),
            client_id=request.client_id,
            redirect_uri=request.redirect_uri,
            user_id=user_id,
            scope=request.scope,
            resource=request.resource,
            code_challenge=request.code_challenge,
            code_challenge_method=request.code_challenge_method,
            issuer=self.issuer,
            binding_id=binding,
            expires_at=moment + timedelta(seconds=self.auth_code_ttl_seconds),
            created_at=moment,
            epoch=epoch,
        )
        self.auth_codes.issue(record)
        return AuthorizationCodeIssued(
            code=code,
            state=request.state,
            issuer=self.issuer,
            redirect_uri=request.redirect_uri,
            scope=request.scope,
            resource=request.resource,
            expires_at=record.expires_at,
        )

    def validate_authorization_callback(
        self,
        params: Mapping[str, str],
        *,
        expected_state: str,
        expected_issuer: str | None = None,
    ) -> tuple[str, str, str]:
        """Validate callback state/iss (RFC 9207) before exchanging code."""
        state = params.get("state", "")
        if not expected_state or not hmac.compare_digest(str(state), expected_state):
            raise OAuthProtocolError("invalid_request", "state mismatch", status=400)
        issuer = params.get("iss", "")
        expected = expected_issuer or self.issuer
        if not issuer or not hmac.compare_digest(str(issuer), expected):
            raise OAuthProtocolError("invalid_request", "issuer (iss) mismatch", status=400)
        if "error" in params:
            raise OAuthProtocolError(
                "access_denied",
                str(params.get("error_description", "authorization denied")),
                status=400,
            )
        code = params.get("code", "")
        if not code:
            raise OAuthProtocolError("invalid_request", "code is required", status=400)
        return code, str(state), issuer

    def exchange_authorization_code(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
        iss: str | None = None,
        now: datetime | None = None,
        dpop_jkt: str | None = None,
    ) -> TokenPair:
        self._validate_client_id_shape(client_id)
        self._rate_limit(self._token_limiter, f"token:code:{client_id}")
        client = self._check_client(client_id)
        self._require_grant(client, AUTHORIZATION_CODE_GRANT)
        if not isinstance(code, str) or not code:
            raise OAuthProtocolError("invalid_request", "code is required", status=400)
        moment = now if now is not None else self.now()
        code_hash = hash_secret(code)
        record = self.auth_codes.consume(code_hash, now=moment)
        if record is None:
            raise OAuthProtocolError(
                "invalid_grant", "invalid, expired or replayed code", status=400
            )
        if record.epoch != self._current_epoch() or self.revocations.is_epoch_revoked(record.epoch):
            raise OAuthProtocolError("invalid_grant", "code epoch revoked", status=400)
        if record.client_id != client.client_id:
            raise OAuthProtocolError("invalid_grant", "code client mismatch", status=400)
        if record.redirect_uri != redirect_uri:
            raise OAuthProtocolError("invalid_grant", "code redirect_uri mismatch", status=400)
        if record.issuer != self.issuer:
            raise OAuthProtocolError("invalid_grant", "code issuer mismatch", status=400)
        if iss is not None and iss != self.issuer:
            raise OAuthProtocolError("invalid_grant", "iss parameter mismatch", status=400)
        if not verify_pkce(code_verifier, record.code_challenge, record.code_challenge_method):
            raise OAuthProtocolError("invalid_grant", "PKCE verification failed", status=400)
        self._current_epoch()
        return self._issue_tokens(
            user_id=record.user_id,
            client_id=record.client_id,
            binding_id=record.binding_id,
            scope=record.scope,
            resource=record.resource,
            now=moment,
            dpop_jkt=dpop_jkt,
        )

    # -- device authorization grant (RFC 8628) --------------------------

    def start_device_authorization(
        self,
        *,
        client_id: str,
        scope: str,
        resource: str | None = None,
        now: datetime | None = None,
    ) -> DeviceAuthorization:
        self._validate_client_id_shape(client_id)
        self._rate_limit(self._device_limiter, f"device:{client_id}")
        client = self._check_client(client_id)
        self._require_grant(client, DEVICE_CODE_GRANT_TYPE)
        scopes = self._check_scope(client, scope)
        resource_value = self._check_resource(resource)
        moment = now if now is not None else self.now()
        epoch = self._current_epoch()
        device_code = secrets.token_urlsafe(40)
        user_code = generate_user_code()
        record = DeviceCodeRecord(
            device_code_hash=hash_secret(device_code),
            user_code_hash=user_code_hash(user_code),
            client_id=client.client_id,
            scope=scopes,
            resource=resource_value,
            issuer=self.issuer,
            expires_at=moment + timedelta(seconds=self.device_code_ttl_seconds),
            interval_seconds=self.device_interval_seconds,
            created_at=moment,
            epoch=epoch,
        )
        self.device_codes.create(record)
        return DeviceAuthorization(
            device_code=device_code,
            user_code=user_code,
            verification_uri=f"{self.issuer}{CONSENT_PATH}",
            expires_in=self.device_code_ttl_seconds,
            interval=self.device_interval_seconds,
        )

    def inspect_device_user_code(
        self, user_code: str, *, now: datetime | None = None
    ) -> DeviceCodeRecord | None:
        moment = now if now is not None else self.now()
        record = self.device_codes.get_by_user_code(user_code_hash(user_code))
        if record is None or record.status != "pending" or moment >= record.expires_at:
            return None
        if record.epoch != self._current_epoch() or self.revocations.is_epoch_revoked(record.epoch):
            return None
        return record

    def preview_device_consent(
        self, user_code: str, *, now: datetime | None = None
    ) -> ConsentPreview:
        record = self.inspect_device_user_code(user_code, now=now)
        if record is None:
            raise OAuthProtocolError("invalid_grant", "invalid or expired user code", status=400)
        client = self._check_client(record.client_id)
        return ConsentPreview(
            client_id=client.client_id,
            client_name=client.name,
            scope=record.scope,
            resource=record.resource,
            status=record.status,
            expires_at=record.expires_at,
        )

    def decide_device_consent(
        self,
        user_code: str,
        *,
        user_id: str,
        approve: bool,
        binding_id: str | None = None,
        now: datetime | None = None,
    ) -> DeviceCodeRecord:
        self._rate_limit(self._consent_limiter, f"consent:{user_id}")
        if not isinstance(user_id, str) or not user_id:
            raise OAuthProtocolError("invalid_request", "session user is required", status=400)
        moment = now if now is not None else self.now()
        record = self.inspect_device_user_code(user_code, now=moment)
        if record is None:
            raise OAuthProtocolError("invalid_grant", "invalid or expired user code", status=400)
        binding = ""
        if approve:
            binding = binding_id or self._default_binding(user_id, record.client_id, record.scope)
        updated = self.device_codes.decide(
            user_code_hash(user_code),
            status="approved" if approve else "denied",
            user_id=user_id,
            binding_id=binding,
            now=moment,
        )
        if updated is None:
            raise OAuthProtocolError("invalid_grant", "user code is no longer pending", status=400)
        return updated

    def poll_device_token(
        self,
        *,
        device_code: str,
        client_id: str,
        now: datetime | None = None,
        dpop_jkt: str | None = None,
    ) -> TokenPair:
        self._validate_client_id_shape(client_id)
        self._rate_limit(self._token_limiter, f"token:device:{client_id}")
        client = self._check_client(client_id)
        self._require_grant(client, DEVICE_CODE_GRANT_TYPE)
        if not isinstance(device_code, str) or not device_code:
            raise OAuthProtocolError("invalid_request", "device_code is required", status=400)
        moment = now if now is not None else self.now()
        code_hash = hash_secret(device_code)
        record = self.device_codes.get_by_device_code(code_hash)
        if record is None or record.client_id != client_id:
            raise OAuthProtocolError("invalid_grant", "invalid device_code", status=400)
        if record.epoch != self._current_epoch() or self.revocations.is_epoch_revoked(record.epoch):
            raise OAuthProtocolError("invalid_grant", "device code epoch revoked", status=400)
        result = self.device_codes.poll(code_hash, now=moment)
        if result.status == "invalid":
            raise OAuthProtocolError("invalid_grant", "invalid device_code", status=400)
        if result.status == "expired":
            raise OAuthProtocolError("expired_token", "device code expired", status=400)
        if result.status == "denied":
            raise OAuthProtocolError("access_denied", "user denied the request", status=400)
        if result.status == "slow_down":
            raise OAuthProtocolError(
                "slow_down",
                "polling too fast",
                status=400,
                headers={"Retry-After": str(result.interval_seconds)},
            )
        if result.status == "pending":
            raise OAuthProtocolError(
                "authorization_pending",
                "authorization is pending",
                status=400,
                headers={"Retry-After": str(result.interval_seconds)},
            )
        if result.status == "consumed" or result.record is None:
            raise OAuthProtocolError("invalid_grant", "device_code already used", status=400)
        approved = result.record
        if approved.user_id is None or not approved.binding_id:
            raise OAuthProtocolError("invalid_grant", "device approval incomplete", status=400)
        return self._issue_tokens(
            user_id=approved.user_id,
            client_id=approved.client_id,
            binding_id=approved.binding_id,
            scope=approved.scope,
            resource=approved.resource,
            now=moment,
            dpop_jkt=dpop_jkt,
        )

    # -- refresh families ------------------------------------------------

    def _refresh_context_valid(self, family: RefreshFamilyRecord) -> bool:
        if family.issuer != self.issuer or family.resource != self.resource:
            return False
        return not self.revocations.is_revoked("binding", family.binding_id)

    def refresh(
        self,
        *,
        refresh_token: str,
        client_id: str,
        now: datetime | None = None,
        dpop_jkt: str | None = None,
    ) -> TokenPair:
        self._validate_client_id_shape(client_id)
        self._rate_limit(self._token_limiter, f"token:refresh:{client_id}")
        client = self._check_client(client_id)
        self._require_grant(client, REFRESH_TOKEN_GRANT)
        if not isinstance(refresh_token, str) or not refresh_token:
            raise OAuthProtocolError("invalid_grant", "refresh_token is required", status=400)
        if "." in refresh_token and refresh_token.count(".") == 2:
            raise OAuthProtocolError("invalid_grant", "refresh tokens are opaque", status=400)
        moment = now if now is not None else self.now()
        token_hash = refresh_token_hash(refresh_token)
        try:
            family = self.refresh_families.get_by_token_hash(token_hash)
        except StoreUnavailable:
            raise
        except Exception as error:
            raise StoreUnavailable(f"refresh store unavailable: {error}") from error
        if family is None or family.client_id != client_id:
            raise OAuthProtocolError("invalid_grant", "invalid refresh token", status=400)
        if not self._refresh_context_valid(family):
            self.refresh_families.revoke(family.family_id, reason="binding_revoked", now=moment)
            raise OAuthProtocolError(
                "invalid_grant", "binding revoked or refresh context mismatch", status=400
            )
        if dpop_jkt != family.dpop_jkt:
            raise OAuthProtocolError("invalid_grant", "DPoP refresh binding mismatch", status=400)
        if family.revoked_at is not None:
            raise OAuthProtocolError("invalid_grant", "refresh family revoked", status=400)
        if self.revocations.is_revoked("refresh_family", family.family_id, epoch=family.epoch):
            raise OAuthProtocolError("invalid_grant", "refresh family revoked", status=400)
        if self._current_epoch() > family.epoch or self.revocations.is_epoch_revoked(family.epoch):
            raise OAuthProtocolError("invalid_grant", "refresh epoch revoked", status=400)
        if moment >= family.absolute_expires_at:
            self.refresh_families.revoke(family.family_id, reason="absolute_expiry", now=moment)
            raise OAuthProtocolError("invalid_grant", "refresh family expired", status=400)
        new_token = new_refresh_token()
        new_hash = refresh_token_hash(new_token)
        rolling_expiry = min(
            moment + timedelta(days=self.refresh_rolling_days),
            family.absolute_expires_at,
        )
        try:
            rotated = self.refresh_families.rotate_if_current(
                family.family_id,
                expected_token_hash=token_hash,
                new_token_hash=new_hash,
                expires_at=rolling_expiry,
                now=moment,
            )
        except StoreUnavailable:
            raise
        except Exception as error:
            raise StoreUnavailable(f"refresh store unavailable: {error}") from error
        if rotated.outcome == "reuse":
            self._revoke_reuse(family.family_id, family.epoch, moment)
            raise OAuthProtocolError(
                "invalid_grant", "refresh token reuse detected; family revoked", status=400
            )
        if rotated.outcome != "rotated" or rotated.record is None:
            raise OAuthProtocolError(
                "invalid_grant", "invalid or expired refresh token", status=400
            )
        updated = rotated.record
        if not self._refresh_context_valid(updated):
            self.refresh_families.revoke(updated.family_id, reason="binding_revoked", now=moment)
            raise OAuthProtocolError(
                "invalid_grant", "binding revoked or refresh context mismatch", status=400
            )
        if dpop_jkt != updated.dpop_jkt:
            self.refresh_families.revoke(
                updated.family_id, reason="dpop_binding_mismatch", now=moment
            )
            raise OAuthProtocolError("invalid_grant", "DPoP refresh binding mismatch", status=400)
        if self.revocations.is_revoked("refresh_family", updated.family_id, epoch=updated.epoch):
            self.refresh_families.revoke(updated.family_id, reason="revoked", now=moment)
            raise OAuthProtocolError("invalid_grant", "refresh family revoked", status=400)
        epoch = self._current_epoch()
        if epoch != updated.epoch:
            self.refresh_families.revoke(updated.family_id, reason="epoch_changed", now=moment)
            raise OAuthProtocolError("invalid_grant", "refresh epoch changed", status=400)
        access_token, claims = mint_mcp_access_token(
            self.keys,
            issuer=self.issuer,
            subject=updated.user_id,
            binding_id=updated.binding_id,
            client_id=updated.client_id,
            scope=updated.scope,
            allowed_scopes=self.allowed_scopes,
            resource=updated.resource,
            ttl_seconds=self.access_ttl_seconds,
            cnf_jkt=dpop_jkt,
            epoch=updated.epoch,
            now=moment,
        )
        return TokenPair(
            access_token=access_token,
            refresh_token=new_token,
            token_type="DPoP" if dpop_jkt else "Bearer",
            expires_in=self.access_ttl_seconds,
            scope=scope_string(updated.scope),
            resource=updated.resource,
            issuer=self.issuer,
            family_id=updated.family_id,
            issued_at=moment,
            expires_at=moment + timedelta(seconds=self.access_ttl_seconds),
            access_claims=claims,
        )

    def _revoke_reuse(self, family_id: str, epoch: int, now: datetime) -> None:
        self.refresh_families.revoke(family_id, reason="refresh_reuse", now=now)
        self.revocations.revoke("refresh_family", family_id, epoch=epoch)
        self.revocations.revoke_epoch(epoch)
        self.refresh_families.revoke_for_epoch(epoch, reason="refresh_reuse", now=now)
        try:
            if self.epochs.is_initialized():
                new_epoch = self.epochs.bump_epoch("refresh_reuse", now=now)
                self.revocations.revoke_all("refresh_reuse", before_epoch=new_epoch)
        except StoreUnavailable:
            # Epoch bump failure is fail-closed for the caller: the explicit
            # family revocation above still killed this family.
            raise

    # -- revocation ------------------------------------------------------

    def revoke(
        self,
        *,
        token: str,
        client_id: str | None = None,
        token_type_hint: str | None = None,
        now: datetime | None = None,
    ) -> None:
        if client_id:
            self._validate_client_id_shape(client_id)
        self._rate_limit(self._token_limiter, f"revoke:{client_id or 'anonymous'}")
        if not isinstance(token, str) or not token:
            return
        moment = now if now is not None else self.now()
        if token.count(".") == 2:
            try:
                claims = self.keys.decode_jwt(token, expected_typ="JWT", now=moment)
            except McpOAuthError:
                return
            if claims.get("token_kind") != "mcp_access":
                return
            if client_id is not None and claims.get("client_id") != client_id:
                return
            jti = claims.get("jti")
            if isinstance(jti, str) and jti:
                self.revocations.revoke("access_jti", jti)
            return
        del token_type_hint
        family = self.refresh_families.get_by_token_hash(refresh_token_hash(token))
        if family is None:
            return
        if client_id is not None and family.client_id != client_id:
            return
        self.refresh_families.revoke(family.family_id, reason="revoked", now=moment)
        self.revocations.revoke("refresh_family", family.family_id, epoch=family.epoch)

    # -- protected resource verification -------------------------------

    def verify_access_token(
        self,
        token: str,
        *,
        now: datetime | None = None,
        replay: bool = True,
        revocation: bool = True,
        expected_binding_id: str | None = None,
        dpop_proof: str | None = None,
        method: str | None = None,
        url: str | None = None,
        expected_dpop_nonce: str | None = None,
    ) -> VerifiedMcpAccessToken:
        moment = now if now is not None else self.now()
        if self.dpop_required and dpop_proof is None:
            raise McpOAuthError("invalid_dpop", "DPoP proof is required", status=401)
        if dpop_proof is not None and (method is None or url is None):
            raise McpOAuthError("invalid_dpop", "DPoP proof requires method and URL", status=401)
        return verify_mcp_access_token(
            self.keys,
            token,
            issuer=self.issuer,
            resource=self.resource,
            allowed_scopes=self.allowed_scopes,
            now=moment,
            replay_store=self.replay if replay else None,
            dpop_replay_store=self.replay,
            revocation_store=self.revocations if revocation else None,
            epoch_store=self.epochs,
            expected_binding_id=expected_binding_id,
            dpop_required=self.dpop_required,
            dpop_proof=dpop_proof,
            method=method,
            url=url,
            expected_dpop_nonce=expected_dpop_nonce or self.dpop_nonce,
        )


def parse_allowed_scopes(scopes: Sequence[str]) -> tuple[str, ...]:
    if isinstance(scopes, str) or not scopes:
        raise ValueError("allowed_scopes must be a non-empty closed sequence")
    parsed = parse_scope(list(scopes))
    if len(parsed) != len(set(parsed)):
        raise ValueError("duplicate allowed scope")
    return parsed


def default_clients_for(
    clients: Sequence[OAuthClientRecord] = (),
) -> AllowlistedClientRegistry:
    return AllowlistedClientRegistry(clients)


__all__ = [
    "AUTH_CODE_TTL_SECONDS",
    "DEVICE_CODE_GRANT_TYPE",
    "DEVICE_CODE_TTL_SECONDS",
    "DEVICE_INTERVAL_SECONDS",
    "MAX_REFRESH_ABSOLUTE_DAYS",
    "AuthorizationCodeIssued",
    "AuthorizationRequest",
    "ConsentPreview",
    "DeviceAuthorization",
    "OAuthService",
    "TokenPair",
    "default_clients_for",
    "generate_user_code",
    "new_pkce_verifier",
    "normalize_user_code",
    "parse_allowed_scopes",
    "pkce_s256_challenge",
    "user_code_hash",
    "validate_loopback_redirect_uri",
    "validate_pkce_challenge",
    "verify_pkce",
]
