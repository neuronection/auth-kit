"""MCP access JWTs (ES256) and closed scopes (plan 258 T2.3 / ADR-0088)."""

from __future__ import annotations

import secrets
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from nx_auth.config import normalize_origin
from nx_auth.mcp_oauth.errors import McpTokenError, StoreUnavailable
from nx_auth.mcp_oauth.keys import McpSigningKeys
from nx_auth.mcp_oauth.store import EpochStore, ReplayStore, RevocationStore, hash_secret

MCP_ACCESS_TOKEN_KIND = "mcp_access"
CANONICAL_MCP_PATH = "/api/v1/mcp-server"
MAX_ACCESS_TTL_SECONDS = 300
DEFAULT_ACCESS_TTL_SECONDS = 300
FUTURE_IAT_SKEW_SECONDS = 60

STUDY_SCOPES: tuple[str, ...] = ("study.read", "study.stage", "study.propose")
CAREER_SCOPES: tuple[str, ...] = ("career.read", "career.propose")
KNOWN_CLOSED_SCOPES: tuple[str, ...] = (*STUDY_SCOPES, *CAREER_SCOPES)


def utc_now(now: datetime | None = None) -> datetime:
    return now if now is not None else datetime.now(UTC)


def normalize_issuer(base_url: str) -> str:
    """Exact configured public issuer/resource base (never derived from Host)."""
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("configured public base URL is required (never Host)")
    return normalize_origin(base_url, allow_root_path=True)


def canonical_resource(issuer: str) -> str:
    return f"{normalize_issuer(issuer)}{CANONICAL_MCP_PATH}"


def parse_scope(
    scope: str | Iterable[str], *, allowed: Sequence[str] | None = None
) -> tuple[str, ...]:
    """Validate a closed, space-delimited scope set (no wildcard/umbrella)."""
    raw_items = scope.split() if isinstance(scope, str) else [str(item) for item in scope]
    if not raw_items:
        raise ValueError("scope is required")
    result: list[str] = []
    for item in raw_items:
        token = item.strip()
        if not token:
            raise ValueError("empty scope token")
        if "*" in token or token.endswith(".*") or token.startswith("."):
            raise ValueError("wildcard/umbrella scopes are forbidden")
        if token in result:
            raise ValueError("duplicate scope")
        result.append(token)
    if allowed is not None:
        allowed_set = set(allowed)
        unknown = [item for item in result if item not in allowed_set]
        if unknown:
            raise ValueError(f"scope(s) not allowed: {', '.join(unknown)}")
    return tuple(result)


def scope_string(scopes: Iterable[str]) -> str:
    return " ".join(scopes)


@dataclass(frozen=True)
class VerifiedMcpAccessToken:
    claims: dict[str, Any]
    issuer: str
    subject: str
    binding_id: str
    client_id: str
    scopes: tuple[str, ...]
    token_id: str
    issued_at: datetime
    expires_at: datetime
    cnf_jkt: str | None = None


def _numeric(claims: Mapping[str, Any], name: str) -> float:
    value = claims.get(name)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise McpTokenError("invalid_token", f"claim {name!r} must be numeric")
    return float(value)


def mint_mcp_access_token(
    keys: McpSigningKeys,
    *,
    issuer: str,
    subject: str,
    binding_id: str,
    client_id: str,
    scope: str | Iterable[str],
    allowed_scopes: Sequence[str] = KNOWN_CLOSED_SCOPES,
    resource: str | None = None,
    ttl_seconds: int = DEFAULT_ACCESS_TTL_SECONDS,
    jti: str | None = None,
    cnf_jkt: str | None = None,
    epoch: int | None = None,
    now: datetime | None = None,
) -> tuple[str, dict[str, Any]]:
    """Mint a short-lived ``mcp_access`` ES256 JWT (≤300 s)."""
    moment = utc_now(now)
    normalized_issuer = normalize_issuer(issuer)
    if not isinstance(subject, str) or not subject:
        raise ValueError("subject is required")
    if not isinstance(binding_id, str) or not binding_id:
        raise ValueError("binding_id is required")
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("client_id is required")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise ValueError("ttl_seconds must be an integer")
    if ttl_seconds < 1 or ttl_seconds > MAX_ACCESS_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be 1..{MAX_ACCESS_TTL_SECONDS}")
    scopes = parse_scope(scope, allowed=allowed_scopes)
    audience = resource if resource is not None else canonical_resource(normalized_issuer)
    if audience != canonical_resource(normalized_issuer):
        raise ValueError("resource must equal <issuer>/api/v1/mcp-server")
    issued_at = int(moment.timestamp())
    expires_at = issued_at + ttl_seconds
    claims: dict[str, Any] = {
        "iss": normalized_issuer,
        "sub": subject,
        "aud": audience,
        "token_kind": MCP_ACCESS_TOKEN_KIND,
        "binding_id": binding_id,
        "client_id": client_id,
        "scope": scope_string(scopes),
        "iat": issued_at,
        "exp": expires_at,
        "jti": jti or secrets.token_urlsafe(16),
    }
    if cnf_jkt is not None:
        if not isinstance(cnf_jkt, str) or not cnf_jkt.strip():
            raise ValueError("cnf_jkt must be a non-empty thumbprint")
        claims["cnf"] = {"jkt": cnf_jkt}
    if epoch is not None:
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise ValueError("epoch must be a positive integer")
        claims["epoch"] = epoch
    token = keys.sign_jwt(claims, typ="JWT")
    return token, claims


def verify_mcp_access_token(
    keys: McpSigningKeys,
    token: str,
    *,
    issuer: str,
    resource: str | None = None,
    allowed_scopes: Sequence[str] = KNOWN_CLOSED_SCOPES,
    now: datetime | None = None,
    leeway_seconds: int = 0,
    replay_store: ReplayStore | None = None,
    dpop_replay_store: ReplayStore | None = None,
    revocation_store: RevocationStore | None = None,
    epoch_store: EpochStore | None = None,
    expected_binding_id: str | None = None,
    dpop_required: bool = False,
    dpop_proof: str | None = None,
    method: str | None = None,
    url: str | None = None,
    expected_dpop_nonce: str | None = None,
) -> VerifiedMcpAccessToken:
    """Verify issuer/audience/kind/ES256/ttl/scope/key/DPoP/replay/revocation."""
    moment = utc_now(now)
    normalized_issuer = normalize_issuer(issuer)
    expected_audience = resource if resource is not None else canonical_resource(normalized_issuer)
    if expected_audience != canonical_resource(normalized_issuer):
        raise McpTokenError("invalid_token", "configured resource mismatch")
    try:
        claims = keys.decode_jwt(token, expected_typ="JWT", now=moment)
    except McpTokenError:
        raise
    except Exception as error:
        raise McpTokenError("invalid_token", str(error)) from error
    if claims.get("token_kind") != MCP_ACCESS_TOKEN_KIND:
        raise McpTokenError("invalid_token", "wrong token kind")
    if claims.get("iss") != normalized_issuer:
        raise McpTokenError("invalid_issuer", "issuer mismatch")
    if claims.get("aud") != expected_audience:
        raise McpTokenError("invalid_audience", "audience mismatch")
    subject = claims.get("sub")
    binding_id = claims.get("binding_id")
    client_id = claims.get("client_id")
    jti = claims.get("jti")
    for name, value in (
        ("sub", subject),
        ("binding_id", binding_id),
        ("client_id", client_id),
        ("jti", jti),
    ):
        if not isinstance(value, str) or not value:
            raise McpTokenError("invalid_token", f"claim {name!r} is required")
    if expected_binding_id is not None and binding_id != expected_binding_id:
        raise McpTokenError("invalid_binding", "binding mismatch")
    iat = _numeric(claims, "iat")
    exp = _numeric(claims, "exp")
    if exp <= iat:
        raise McpTokenError("invalid_token", "exp must follow iat")
    if exp - iat > MAX_ACCESS_TTL_SECONDS:
        raise McpTokenError("invalid_token", f"access TTL exceeds {MAX_ACCESS_TTL_SECONDS}s")
    now_ts = moment.timestamp()
    if now_ts >= exp + leeway_seconds:
        raise McpTokenError("expired", "access token expired")
    if now_ts < iat - FUTURE_IAT_SKEW_SECONDS:
        raise McpTokenError("invalid_token", "iat is too far in the future")
    if exp > now_ts + MAX_ACCESS_TTL_SECONDS + FUTURE_IAT_SKEW_SECONDS + max(0, leeway_seconds):
        raise McpTokenError("invalid_token", "access token expiry exceeds skew bound")
    epoch_claim_raw = claims.get("epoch")
    epoch_claim: int | None = None
    if epoch_claim_raw is not None:
        if (
            isinstance(epoch_claim_raw, bool)
            or not isinstance(epoch_claim_raw, int)
            or epoch_claim_raw < 1
        ):
            raise McpTokenError("invalid_token", "epoch claim must be a positive integer")
        epoch_claim = epoch_claim_raw
    elif epoch_store is not None:
        raise McpTokenError("invalid_token", "epoch claim is required")
    if epoch_store is not None:
        try:
            current_epoch = int(epoch_store.current_epoch())
        except StoreUnavailable:
            raise
        except Exception as error:
            raise StoreUnavailable(f"epoch store unavailable: {error}") from error
        if epoch_claim != current_epoch:
            raise McpTokenError("revoked", "access token epoch revoked")
    scope_value = claims.get("scope")
    if not isinstance(scope_value, str):
        raise McpTokenError("invalid_token", "scope claim is required")
    try:
        scopes = parse_scope(scope_value, allowed=allowed_scopes)
    except ValueError as error:
        raise McpTokenError("invalid_scope", str(error)) from error
    cnf = claims.get("cnf")
    cnf_jkt: str | None = None
    if cnf is not None:
        if not isinstance(cnf, Mapping):
            raise McpTokenError("invalid_token", "cnf must be an object")
        value = cnf.get("jkt")
        if not isinstance(value, str) or not value:
            raise McpTokenError("invalid_token", "cnf.jkt must be a non-empty string")
        cnf_jkt = value
    if dpop_required and cnf_jkt is None:
        raise McpTokenError("invalid_token", "DPoP-bound token required")
    if cnf_jkt is not None and dpop_proof is None:
        raise McpTokenError("invalid_token", "DPoP-bound token rejected as Bearer")
    if dpop_proof is not None:
        if method is None or url is None:
            raise McpTokenError("invalid_token", "DPoP verification needs htm/htu context")
        from nx_auth.mcp_oauth.dpop import verify_dpop_proof

        proof_replay_store = dpop_replay_store if dpop_replay_store is not None else replay_store
        result = verify_dpop_proof(
            dpop_proof,
            method=method,
            url=url,
            access_token=token,
            expected_nonce=expected_dpop_nonce,
            now=moment,
            replay_store=proof_replay_store,
        )
        if cnf_jkt is not None and result.jkt != cnf_jkt:
            raise McpTokenError("invalid_dpop", "DPoP key does not match cnf.jkt")
        if cnf_jkt is None:
            raise McpTokenError("invalid_dpop", "DPoP proof supplied for unbound Bearer token")
    if revocation_store is not None:
        try:
            if revocation_store.is_revoked("access_jti", str(jti), epoch=epoch_claim):
                raise McpTokenError("revoked", "access token revoked")
            if revocation_store.is_revoked("binding", str(binding_id), epoch=epoch_claim):
                raise McpTokenError("revoked", "binding revoked")
            if epoch_claim is not None and revocation_store.is_epoch_revoked(epoch_claim):
                raise McpTokenError("revoked", "access token epoch revoked")
        except StoreUnavailable:
            raise
        except McpTokenError:
            raise
        except Exception as error:
            raise StoreUnavailable(f"revocation store unavailable: {error}") from error
    if replay_store is not None:
        expires_at = datetime.fromtimestamp(exp, UTC)
        try:
            claimed = replay_store.claim(
                str(binding_id),
                str(jti),
                expires_at=expires_at,
                now=moment,
            )
        except StoreUnavailable:
            raise
        except Exception as error:
            raise StoreUnavailable(f"replay store unavailable: {error}") from error
        if not claimed:
            raise McpTokenError("replay", "access token replayed")
    return VerifiedMcpAccessToken(
        claims=claims,
        issuer=normalized_issuer,
        subject=str(subject),
        binding_id=str(binding_id),
        client_id=str(client_id),
        scopes=scopes,
        token_id=str(jti),
        issued_at=datetime.fromtimestamp(iat, UTC),
        expires_at=datetime.fromtimestamp(exp, UTC),
        cnf_jkt=cnf_jkt,
    )


def new_refresh_token() -> str:
    """Opaque 256-bit refresh secret (never a JWT / token_kind)."""
    return secrets.token_urlsafe(32)


def refresh_token_hash(token: str) -> str:
    return hash_secret(token)


def refresh_absolute_deadline(now: datetime, days: int = 30) -> datetime:
    if days < 1 or days > 30:
        raise ValueError("refresh absolute cap must be 1..30 days")
    return now + timedelta(days=days)


def is_jwt_like(value: str) -> bool:
    return value.count(".") == 2


__all__ = [
    "CANONICAL_MCP_PATH",
    "CAREER_SCOPES",
    "DEFAULT_ACCESS_TTL_SECONDS",
    "KNOWN_CLOSED_SCOPES",
    "MAX_ACCESS_TTL_SECONDS",
    "MCP_ACCESS_TOKEN_KIND",
    "STUDY_SCOPES",
    "VerifiedMcpAccessToken",
    "canonical_resource",
    "is_jwt_like",
    "mint_mcp_access_token",
    "new_refresh_token",
    "normalize_issuer",
    "parse_scope",
    "refresh_absolute_deadline",
    "refresh_token_hash",
    "scope_string",
    "verify_mcp_access_token",
]
