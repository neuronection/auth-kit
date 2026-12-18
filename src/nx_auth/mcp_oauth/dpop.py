"""Reviewed RFC 9449 DPoP decision layer (default off; no pydpop).

Built only over joserfc JWS/JWK + cryptography (through joserfc) with an
algorithm allowlist, ``typ=dpop+jwt``, ``htm``/normalized ``htu``/``iat``/
``jti``/``ath`` and optional nonce.  DPoP is OFF by default
(``dpop_required=false`` and metadata does not advertise it) until security
review accepts it; enabling it requires a server-issued nonce when
configured and replay tracking through ``ReplayStore``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast
from urllib.parse import urlsplit

try:
    from joserfc import jwk as _jwk
    from joserfc import jws as _jws
    from joserfc.errors import JoseError as _JoseError
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "nx_auth.mcp_oauth requires the optional native-oauth extra: "
        "pip install 'neuronection-auth-kit[native-oauth]'"
    ) from exc

from nx_auth.mcp_oauth.errors import DPoPError
from nx_auth.mcp_oauth.store import ReplayStore

DPOP_ALGORITHMS: tuple[str, ...] = ("ES256", "ES384", "ES512", "PS256", "RS256")
MAX_PROOF_AGE_SECONDS = 300
_ALLOWED_KTY = frozenset({"EC", "RSA", "OKP"})
_PRIVATE_FIELDS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})


@dataclass(frozen=True)
class DPoPResult:
    jkt: str
    claims: dict[str, Any]
    algorithm: str
    nonce: str | None = None


def _b64url_sha256(value: str) -> str:
    digest = hashlib.sha256(value.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def normalize_htu(url: str) -> str:
    """Normalize an HTTP target URI per RFC 9449 (no query/fragment/users)."""
    if not isinstance(url, str) or not url.strip():
        raise DPoPError("invalid_dpop_proof", "htu must be a URI")
    text = url.strip()
    if any(character in text for character in "\r\n\t "):
        raise DPoPError("invalid_dpop_proof", "htu contains whitespace")
    parts = urlsplit(text)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise DPoPError("invalid_dpop_proof", "htu scheme must be http or https")
    if parts.username is not None or parts.password is not None:
        raise DPoPError("invalid_dpop_proof", "htu must not carry credentials")
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as error:
        raise DPoPError("invalid_dpop_proof", "htu host/port is malformed") from error
    if not hostname:
        raise DPoPError("invalid_dpop_proof", "htu host is required")
    host = hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80
    hostport = host if port is None or port == default_port else f"{host}:{port}"
    path = parts.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    return f"{scheme}://{hostport}{path}"


def _decode_header(proof: str) -> tuple[dict[str, Any], Any, str]:
    if not isinstance(proof, str) or proof.count(".") != 2:
        raise DPoPError("invalid_dpop_proof", "DPoP proof must be a compact JWS")
    try:
        signature = _jws.extract_compact(proof.encode("ascii"))
        header_raw = signature.headers()
    except Exception as error:
        raise DPoPError("invalid_dpop_proof", "DPoP proof header is malformed") from error
    if not isinstance(header_raw, dict):
        raise DPoPError("invalid_dpop_proof", "DPoP proof header is malformed")
    header = dict(header_raw)
    if header.get("typ") != "dpop+jwt":
        raise DPoPError("invalid_dpop_proof", "typ must be dpop+jwt")
    algorithm = header.get("alg")
    if not isinstance(algorithm, str) or algorithm not in DPOP_ALGORITHMS:
        raise DPoPError("invalid_dpop_proof", "DPoP alg is not allowlisted")
    jwk_raw = header.get("jwk")
    if not isinstance(jwk_raw, Mapping):
        raise DPoPError("invalid_dpop_proof", "DPoP proof requires a jwk header")
    jwk_dict = dict(jwk_raw)
    for field in _PRIVATE_FIELDS:
        if field in jwk_dict:
            raise DPoPError("invalid_dpop_proof", "private key material in DPoP jwk header")
    kty = jwk_dict.get("kty")
    if not isinstance(kty, str) or kty not in _ALLOWED_KTY:
        raise DPoPError("invalid_dpop_proof", "DPoP jwk must be an asymmetric public key")
    try:
        key_data: dict[str, str | list[str]] = dict(jwk_dict)
        key = _jwk.import_key(key_data, cast(Literal["EC", "RSA", "OKP"], kty))
    except Exception as error:
        raise DPoPError("invalid_dpop_proof", "DPoP jwk is invalid") from error
    if getattr(key, "is_private", False):
        raise DPoPError("invalid_dpop_proof", "private key material in DPoP jwk header")
    thumbprint_dict = {
        field: str(jwk_dict[field])
        for field in ("kty", "crv", "x", "y", "n", "e")
        if field in jwk_dict
    }
    try:
        jkt = str(_jwk.thumbprint(thumbprint_dict))
    except Exception as error:
        raise DPoPError("invalid_dpop_proof", "cannot compute DPoP jwk thumbprint") from error
    return header, key, jkt


def _verify_signature(proof: str, key: Any, algorithm: str) -> dict[str, Any]:
    try:
        signature = _jws.deserialize_compact(proof, key, algorithms=[algorithm])
    except _JoseError as error:
        raise DPoPError("invalid_dpop_proof", f"DPoP signature invalid: {error}") from error
    except Exception as error:
        raise DPoPError("invalid_dpop_proof", "DPoP signature invalid") from error
    payload = signature.payload
    if isinstance(payload, bytes):
        try:
            payload_text = payload.decode("utf-8")
        except UnicodeDecodeError as error:
            raise DPoPError("invalid_dpop_proof", "DPoP payload is not UTF-8") from error
    else:
        payload_text = str(payload)
    try:
        claims = json.loads(payload_text)
    except json.JSONDecodeError as error:
        raise DPoPError("invalid_dpop_proof", "DPoP payload is not JSON") from error
    if not isinstance(claims, dict):
        raise DPoPError("invalid_dpop_proof", "DPoP payload must be a JSON object")
    return dict(claims)


def verify_dpop_proof(
    proof: str,
    *,
    method: str,
    url: str,
    access_token: str | None = None,
    expected_nonce: str | None = None,
    allowed_algorithms: Sequence[str] = DPOP_ALGORITHMS,
    now: datetime | None = None,
    replay_store: ReplayStore | None = None,
) -> DPoPResult:
    """Verify one DPoP proof; raises :class:`DPoPError` on every failure."""
    moment = now if now is not None else datetime.now(UTC)
    header, key, jkt = _decode_header(proof)
    algorithm = str(header["alg"])
    if algorithm not in allowed_algorithms:
        raise DPoPError("invalid_dpop_proof", "DPoP alg is not allowed")
    claims = _verify_signature(proof, key, algorithm)
    htm = claims.get("htm")
    if not isinstance(htm, str) or htm.upper() != method.upper():
        raise DPoPError("invalid_dpop_proof", "htm does not match request method")
    htu = claims.get("htu")
    if not isinstance(htu, str):
        raise DPoPError("invalid_dpop_proof", "htu is required")
    if normalize_htu(htu) != normalize_htu(url):
        raise DPoPError("invalid_dpop_proof", "htu does not match request URI")
    iat = claims.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, (int, float)):
        raise DPoPError("invalid_dpop_proof", "iat must be numeric")
    now_ts = moment.timestamp()
    if abs(now_ts - float(iat)) > MAX_PROOF_AGE_SECONDS:
        raise DPoPError("invalid_dpop_proof", "DPoP proof is stale or in the future")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti.strip() or len(jti) > 256:
        raise DPoPError("invalid_dpop_proof", "jti is required")
    if expected_nonce is not None:
        nonce = claims.get("nonce")
        if not isinstance(nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
            raise DPoPError(
                "use_dpop_nonce",
                "a fresh DPoP nonce is required",
                status=401,
                headers={"WWW-Authenticate": 'DPoP error="use_dpop_nonce"'},
            )
    elif "nonce" in claims and not isinstance(claims["nonce"], str):
        raise DPoPError("invalid_dpop_proof", "nonce must be a string")
    if access_token is not None:
        ath = claims.get("ath")
        if not isinstance(ath, str) or not ath:
            raise DPoPError("invalid_dpop_proof", "ath is required for DPoP access tokens")
        expected_ath = _b64url_sha256(access_token)
        if not hmac.compare_digest(ath, expected_ath):
            raise DPoPError("invalid_dpop_proof", "ath does not match access token")
    elif "ath" in claims:
        raise DPoPError("invalid_dpop_proof", "ath is only valid with an access token")
    if replay_store is not None:
        expires_at = datetime.fromtimestamp(float(iat) + MAX_PROOF_AGE_SECONDS, UTC)
        claimed = replay_store.claim(
            f"dpop:{jkt}",
            jti,
            expires_at=expires_at,
            now=moment,
        )
        if not claimed:
            raise DPoPError("invalid_dpop_proof", "DPoP proof replayed")
    return DPoPResult(
        jkt=jkt,
        claims=claims,
        algorithm=algorithm,
        nonce=str(claims["nonce"]) if isinstance(claims.get("nonce"), str) else None,
    )


def create_dpop_proof(
    private_key: Any,
    *,
    method: str,
    url: str,
    access_token: str | None = None,
    nonce: str | None = None,
    now: datetime | None = None,
    jti: str | None = None,
    algorithm: str = "ES256",
) -> str:
    """Create a DPoP proof for tests/clients (symmetric with verification)."""
    import secrets

    moment = now if now is not None else datetime.now(UTC)
    if algorithm not in DPOP_ALGORITHMS:
        raise ValueError("algorithm is not allowlisted")
    public = private_key.as_dict(private=False)
    public = {
        field: str(public[field]) for field in ("kty", "crv", "x", "y", "n", "e") if field in public
    }
    header = {"alg": algorithm, "typ": "dpop+jwt", "jwk": public}
    claims: dict[str, Any] = {
        "htm": method.upper(),
        "htu": url,
        "iat": int(moment.timestamp()),
        "jti": jti or secrets.token_urlsafe(16),
    }
    if access_token is not None:
        claims["ath"] = _b64url_sha256(access_token)
    if nonce is not None:
        claims["nonce"] = nonce
    try:
        return str(
            _jws.serialize_compact(header, json.dumps(claims), private_key, algorithms=[algorithm])
        )
    except Exception as error:  # pragma: no cover
        raise DPoPError("invalid_dpop_proof", f"cannot sign proof: {error}") from error


__all__ = [
    "DPOP_ALGORITHMS",
    "MAX_PROOF_AGE_SECONDS",
    "DPoPResult",
    "create_dpop_proof",
    "normalize_htu",
    "verify_dpop_proof",
]
