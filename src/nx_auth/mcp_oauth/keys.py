"""Separate MCP signing keys and public-only JWKS (plan 258 T2.3 / ADR-0088).

MCP access tokens are ES256 JWTs signed by key material that is completely
separate from the family three-key ``KeyRing``.  Key material comes from
``<P>_MCP_SIGNING_KEY`` / ``<P>_MCP_SIGNING_KEY_PREVIOUS`` / ``<P>_MCP_SIGNING_KID``
(environment) or a 0600 ``config_dir/mcp_signing_keys.json``.  Desktop/local
may generate the file on first run; server mode requires configured material
and fails boot on absent, malformed, weak, duplicate or private-in-public
input.  The active key signs ES256; previous keys verify only during a
bounded overlap (at most 30 days).  JWKS is public-only and never carries
private parameters.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

try:
    from joserfc import jwk as _jwk
    from joserfc import jws as _jws
    from joserfc import jwt as _jwt
    from joserfc.errors import JoseError as _JoseError
except ImportError as exc:  # pragma: no cover - exercised in a base install
    raise ImportError(
        "nx_auth.mcp_oauth requires the optional native-oauth extra: "
        "pip install 'neuronection-auth-kit[native-oauth]'"
    ) from exc

from nx_auth.mcp_oauth.errors import McpSigningKeyError, McpTokenError

KEY_FILE_MODE = 0o600
MAX_OVERLAP_DAYS = 30
DEFAULT_OVERLAP_DAYS = 30
JWKS_CACHE_CONTROL = "public, max-age=300"
_PRIVATE_JWK_FIELDS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
_PUBLIC_JWK_FIELDS = ("kty", "crv", "x", "y", "kid", "alg", "use")
_PLACEHOLDER_VALUES = frozenset(
    {"changeme", "change-me", "secret", "test", "example", "placeholder", "insecure"}
)


def _now(now: datetime | None = None) -> datetime:
    return now if now is not None else datetime.now(UTC)


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(data: str) -> bytes:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _parse_iso(value: object, label: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise McpSigningKeyError("malformed_key", f"{label} must be an ISO timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise McpSigningKeyError("malformed_key", f"{label} is not a timestamp") from error
    if parsed.tzinfo is None:
        raise McpSigningKeyError("malformed_key", f"{label} must carry a timezone")
    return parsed.astimezone(UTC)


def _reject_duplicate_json_keys(text: str) -> None:
    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise McpSigningKeyError("duplicate_key", f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    json.loads(text, object_pairs_hook=hook)


def _private_jwk_from_material(material: object, *, label: str) -> Any:
    """Parse PEM or JWK private material into a validated P-256 private key."""
    if isinstance(material, Mapping):
        raw: object = dict(material)
    elif isinstance(material, str):
        text = material.strip()
        if not text or text.lower() in _PLACEHOLDER_VALUES:
            raise McpSigningKeyError("weak_key", f"{label} is empty or placeholder material")
        if text.startswith("{"):
            try:
                _reject_duplicate_json_keys(text)
                raw = json.loads(text)
            except json.JSONDecodeError as error:
                raise McpSigningKeyError("malformed_key", f"{label} is malformed JSON") from error
        else:
            raw = text
    else:
        raise McpSigningKeyError("malformed_key", f"{label} must be a JWK or PEM string")
    try:
        if isinstance(raw, dict):
            if raw.get("kty") != "EC":
                raise McpSigningKeyError("weak_key", f"{label} must be an EC P-256 key")
            if raw.get("crv") != "P-256":
                raise McpSigningKeyError("weak_key", f"{label} must use curve P-256")
            if "d" not in raw:
                raise McpSigningKeyError("malformed_key", f"{label} lacks private material")
            for field in ("x", "y", "d"):
                value = raw.get(field)
                if not isinstance(value, str) or len(value) < 32:
                    raise McpSigningKeyError("weak_key", f"{label}.{field} is too short")
            key = _jwk.import_key(raw, "EC")
        elif isinstance(raw, str) and "BEGIN" in raw:
            key = _jwk.import_key(raw, "EC")
        else:
            raise McpSigningKeyError("malformed_key", f"{label} is not PEM or JWK material")
    except McpSigningKeyError:
        raise
    except Exception as error:  # joserfc/cryptography parse failure
        raise McpSigningKeyError("malformed_key", f"{label} is malformed: {error}") from error
    if not getattr(key, "is_private", False):
        raise McpSigningKeyError("malformed_key", f"{label} is not a private key")
    if key.key_type != "EC" or key.curve_name != "P-256":
        raise McpSigningKeyError("weak_key", f"{label} must be an ES256 (P-256) key")
    return key


def _public_dict(jwk_obj: Any) -> dict[str, str]:
    private = jwk_obj.as_dict(private=True)
    public = {field: str(private[field]) for field in ("kty", "crv", "x", "y")}
    kid = private.get("kid")
    if isinstance(kid, str) and kid:
        public["kid"] = kid
    public["alg"] = "ES256"
    public["use"] = "sig"
    return public


def validate_public_jwk(document: Mapping[str, Any]) -> dict[str, str]:
    """Validate public JWK material; reject any private parameter (never accept `d`)."""
    if not isinstance(document, Mapping):
        raise McpSigningKeyError("malformed_key", "public JWK must be an object")
    for field in _PRIVATE_JWK_FIELDS:
        if field in document:
            raise McpSigningKeyError(
                "private_in_public",
                f"private key parameter {field!r} is forbidden in public material",
            )
    for field in ("kty", "crv", "x", "y", "kid"):
        if not isinstance(document.get(field), str) or not document[field]:
            raise McpSigningKeyError("malformed_key", f"public JWK missing {field!r}")
    if document["kty"] != "EC" or document["crv"] != "P-256":
        raise McpSigningKeyError("weak_key", "public JWK must be EC P-256")
    alg = document.get("alg", "ES256")
    use = document.get("use", "sig")
    if alg != "ES256" or use != "sig":
        raise McpSigningKeyError("malformed_key", "public JWK alg/use must be ES256/sig")
    return {field: str(document[field]) for field in _PUBLIC_JWK_FIELDS if field in document} | {
        "alg": "ES256",
        "use": "sig",
    }


@dataclass(frozen=True)
class _KeyEntry:
    kid: str
    key: Any
    overlap_until: datetime | None = None
    created_at: datetime | None = None


class McpSigningKeys:
    """Active + bounded-overlap previous ES256 keys with public-only JWKS."""

    def __init__(
        self,
        *,
        active_kid: str,
        active_key: Any,
        previous: Sequence[_KeyEntry] = (),
        overlap_days: int = DEFAULT_OVERLAP_DAYS,
    ) -> None:
        if not isinstance(active_kid, str) or not active_kid.strip():
            raise McpSigningKeyError("malformed_key", "active kid is required")
        if overlap_days < 0 or overlap_days > MAX_OVERLAP_DAYS:
            raise McpSigningKeyError("weak_overlap", f"overlap_days must be 0..{MAX_OVERLAP_DAYS}")
        self.overlap_days = overlap_days
        self._active = _KeyEntry(kid=active_kid, key=active_key)
        self._previous: tuple[_KeyEntry, ...] = tuple(previous)
        self._validate_distinct()

    @staticmethod
    def _validate_key(key: Any, label: str) -> None:
        if not getattr(key, "is_private", False):
            raise McpSigningKeyError("malformed_key", f"{label} has no private material")
        if getattr(key, "key_type", None) != "EC" or getattr(key, "curve_name", None) != "P-256":
            raise McpSigningKeyError("weak_key", f"{label} must be an ES256 (P-256) key")

    def _validate_distinct(self) -> None:
        entries = (self._active, *self._previous)
        for entry in entries:
            self._validate_key(entry.key, f"key {entry.kid!r}")
        kids = [entry.kid for entry in entries]
        if len(set(kids)) != len(kids):
            raise McpSigningKeyError("duplicate_key", "duplicate MCP signing kid")
        thumbprints = [self._thumbprint(entry.key) for entry in entries]
        if len(set(thumbprints)) != len(thumbprints):
            raise McpSigningKeyError("duplicate_key", "duplicate MCP signing key material")

    @staticmethod
    def _thumbprint(key: Any) -> str:
        private = key.as_dict(private=True)
        public = {field: str(private[field]) for field in ("kty", "crv", "x", "y")}
        return str(_jwk.thumbprint(public))

    @property
    def active_kid(self) -> str:
        return self._active.kid

    @property
    def active_key(self) -> Any:
        return self._active.key

    def _active_previous(self, now: datetime) -> tuple[_KeyEntry, ...]:
        return tuple(
            entry
            for entry in self._previous
            if entry.overlap_until is None or now < entry.overlap_until
        )

    def public_jwks(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Public JWK set only — `kty/crv/x/y/kid/alg/use`, never private fields."""
        moment = _now(now)
        keys: list[dict[str, str]] = []
        for entry in (self._active, *self._active_previous(moment)):
            public = _public_dict(entry.key)
            public["kid"] = entry.kid
            ordered = {field: public[field] for field in _PUBLIC_JWK_FIELDS}
            keys.append(ordered)
        document = {"keys": keys}
        # Defensive validation: every emitted JWK must pass the public-only
        # check (no d / private label can ever leak).
        document["keys"] = [validate_public_jwk(key) for key in keys]
        return document

    @property
    def jwks_headers(self) -> dict[str, str]:
        return {"Cache-Control": JWKS_CACHE_CONTROL}

    def sign_jwt(
        self,
        claims: Mapping[str, Any],
        *,
        typ: str = "JWT",
        extra_header: Mapping[str, Any] | None = None,
    ) -> str:
        """Sign claims with the active ES256 key and its `kid`."""
        header: dict[str, Any] = {"alg": "ES256", "kid": self._active.kid, "typ": typ}
        if extra_header:
            header.update(dict(extra_header))
            if header.get("alg") != "ES256":
                raise McpSigningKeyError("weak_key", "alg is fixed to ES256")
            header["kid"] = self._active.kid
        try:
            token = _jwt.encode(header, dict(claims), self._active.key, algorithms=["ES256"])
        except Exception as error:  # pragma: no cover - signing failure
            raise McpSigningKeyError("signing_failed", str(error)) from error
        return str(token)

    def _key_for_kid(self, kid: str, now: datetime) -> Any:
        if kid == self._active.kid:
            return self._active.key
        for entry in self._active_previous(now):
            if entry.kid == kid:
                return entry.key
        raise McpTokenError("unknown_kid", f"unknown MCP signing kid {kid!r}")

    @staticmethod
    def _header(token: str) -> dict[str, Any]:
        try:
            signature = _jws.extract_compact(token.encode("ascii"))
            headers = signature.headers()
        except Exception as error:
            raise McpTokenError("invalid_token", "malformed token header") from error
        if not isinstance(headers, dict):
            raise McpTokenError("invalid_token", "malformed token header")
        return dict(headers)

    def decode_jwt(
        self,
        token: str,
        *,
        expected_typ: str = "JWT",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Verify ES256 signature with active/previous (in overlap) by `kid`."""
        if not isinstance(token, str) or token.count(".") != 2:
            raise McpTokenError("invalid_token", "malformed access token")
        moment = _now(now)
        header = self._header(token)
        if header.get("alg") != "ES256":
            raise McpTokenError("invalid_alg", "MCP access tokens require ES256")
        if header.get("typ") != expected_typ:
            raise McpTokenError("invalid_typ", f"expected typ {expected_typ}")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise McpTokenError("unknown_kid", "missing kid")
        key = self._key_for_kid(kid, moment)
        public_data: dict[str, str | list[str]] = dict(_public_dict(key) | {"kid": kid})
        public = _jwk.import_key(public_data, "EC")
        try:
            decoded = _jwt.decode(token, public, algorithms=["ES256"])
        except _JoseError as error:
            raise McpTokenError("invalid_token", str(error)) from error
        claims = decoded.claims
        if not isinstance(claims, dict):
            raise McpTokenError("invalid_token", "malformed token claims")
        return dict(claims)

    def rotate(
        self,
        new_key: Any,
        new_kid: str,
        *,
        now: datetime | None = None,
        overlap_days: int | None = None,
    ) -> tuple[str, ...]:
        """Promote `new_key`, retain old active as previous, drop expired keys.

        Returns the kids that were dropped by this rotation.
        """
        if not isinstance(new_kid, str) or not new_kid.strip():
            raise McpSigningKeyError("malformed_key", "new kid is required")
        moment = _now(now)
        days = self.overlap_days if overlap_days is None else overlap_days
        if days < 0 or days > MAX_OVERLAP_DAYS:
            raise McpSigningKeyError("weak_overlap", f"overlap_days must be 0..{MAX_OVERLAP_DAYS}")
        kept = [
            entry
            for entry in self._previous
            if entry.overlap_until is None or moment < entry.overlap_until
        ]
        dropped = [entry.kid for entry in self._previous if entry not in kept]
        old_active = _KeyEntry(
            kid=self._active.kid,
            key=self._active.key,
            overlap_until=moment + timedelta(days=days),
            created_at=self._active.created_at,
        )
        # Validate the complete prospective key set before mutating state, so
        # a malformed/duplicate rotation leaves the current keys intact.
        trial = McpSigningKeys(
            active_kid=new_kid,
            active_key=new_key,
            previous=(*kept, old_active),
            overlap_days=self.overlap_days,
        )
        self._previous = trial._previous
        self._active = trial._active
        return tuple(dropped)

    def remove(
        self,
        kid: str,
        *,
        epoch_store: Any | None = None,
        revocation_store: Any | None = None,
        now: datetime | None = None,
    ) -> bool:
        """Remove a key; removing a trusted key bumps/revokes affected epochs."""
        moment = _now(now)
        known = {entry.kid for entry in (self._active, *self._previous)}
        if kid not in known:
            return False
        if kid == self._active.kid:
            if not self._previous:
                raise McpSigningKeyError("key_in_use", "cannot remove the only signing key")
            replacement = self._previous[0]
            self._previous = tuple(entry for entry in self._previous if entry is not replacement)
            self._active = replacement
        else:
            self._previous = tuple(entry for entry in self._previous if entry.kid != kid)
        self._validate_distinct()
        if epoch_store is not None:
            new_epoch = int(epoch_store.bump_epoch("mcp_signing_key_removed"))
            if revocation_store is not None:
                revocation_store.revoke_all("mcp_signing_key_removed", before_epoch=new_epoch)
        elif revocation_store is not None:
            revocation_store.revoke_all("mcp_signing_key_removed")
        del moment
        return True

    def export_file_payload(self, *, now: datetime | None = None) -> dict[str, Any]:
        moment = _now(now)
        active = self._active
        previous = list(self._active_previous(moment))
        return {
            "version": 1,
            "active": {
                "kid": active.kid,
                "key": active.key.as_dict(private=True),
                "created_at": _iso(active.created_at or moment),
            },
            "previous": [
                {
                    "kid": entry.kid,
                    "key": entry.key.as_dict(private=True),
                    "created_at": _iso(entry.created_at or moment),
                    "overlap_until": _iso(entry.overlap_until or moment),
                }
                for entry in previous
            ],
        }

    def save_to_file(
        self,
        path: Path,
        *,
        now: datetime | None = None,
        private_key_in_public: bool = False,
    ) -> None:
        """Write the key file atomically at 0600."""
        if private_key_in_public:
            raise McpSigningKeyError(
                "private_in_public",
                "private key material cannot be written into public material",
            )
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.export_file_payload(now=now), indent=0)
        tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, KEY_FILE_MODE)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                if hasattr(os, "fchmod"):
                    os.fchmod(handle.fileno(), KEY_FILE_MODE)
                handle.write(payload + "\n")
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)

    @classmethod
    def generate(
        cls,
        *,
        kid: str | None = None,
        overlap_days: int = DEFAULT_OVERLAP_DAYS,
        now: datetime | None = None,
    ) -> McpSigningKeys:
        key = _jwk.generate_key("EC", "P-256", parameters={"kid": kid} if kid else None)
        active_kid = kid or f"mcp-{_jwk.thumbprint(_public_dict(key))[:12]}"
        return cls(
            active_kid=active_kid,
            active_key=key,
            overlap_days=overlap_days,
        )

    @classmethod
    def from_env(
        cls,
        prefix: str,
        *,
        env: Mapping[str, str] | None = None,
        overlap_days: int = DEFAULT_OVERLAP_DAYS,
        now: datetime | None = None,
    ) -> McpSigningKeys | None:
        values = env if env is not None else os.environ
        active_raw = values.get(f"{prefix}_MCP_SIGNING_KEY", "")
        previous_raw = values.get(f"{prefix}_MCP_SIGNING_KEY_PREVIOUS", "")
        active_kid = values.get(f"{prefix}_MCP_SIGNING_KID", "").strip()
        previous_kid = values.get(f"{prefix}_MCP_SIGNING_KID_PREVIOUS", "").strip()
        previous_until_raw = values.get(f"{prefix}_MCP_SIGNING_KEY_PREVIOUS_UNTIL", "").strip()
        if (
            not active_raw
            and not previous_raw
            and not active_kid
            and not previous_kid
            and not previous_until_raw
        ):
            return None
        if not active_raw:
            raise McpSigningKeyError(
                "missing_key",
                f"partial MCP signing env for {prefix!r}: active key is required",
            )
        moment = _now(now)
        if overlap_days < 0 or overlap_days > MAX_OVERLAP_DAYS:
            raise McpSigningKeyError("weak_overlap", f"overlap_days must be 0..{MAX_OVERLAP_DAYS}")
        active_key = _private_jwk_from_material(active_raw, label=f"{prefix}_MCP_SIGNING_KEY")
        if not active_kid:
            active_kid = f"mcp-{_jwk.thumbprint(_public_dict(active_key))[:12]}"
        previous: list[_KeyEntry] = []
        if previous_until_raw and not previous_raw:
            raise McpSigningKeyError(
                "malformed_key",
                f"{prefix}_MCP_SIGNING_KEY_PREVIOUS_UNTIL requires previous key material",
            )
        if previous_raw:
            if not previous_until_raw:
                raise McpSigningKeyError(
                    "missing_overlap_expiry",
                    f"{prefix}_MCP_SIGNING_KEY_PREVIOUS_UNTIL is required with "
                    f"{prefix}_MCP_SIGNING_KEY_PREVIOUS (fixed ISO expiry, ≤30 days)",
                )
            overlap_until = _parse_iso(
                previous_until_raw,
                f"{prefix}_MCP_SIGNING_KEY_PREVIOUS_UNTIL",
            )
            if overlap_until > moment + timedelta(days=MAX_OVERLAP_DAYS):
                raise McpSigningKeyError(
                    "weak_overlap",
                    f"previous key overlap_until exceeds {MAX_OVERLAP_DAYS} days",
                )
            previous_key = _private_jwk_from_material(
                previous_raw, label=f"{prefix}_MCP_SIGNING_KEY_PREVIOUS"
            )
            if not previous_kid:
                previous_kid = f"mcp-{_jwk.thumbprint(_public_dict(previous_key))[:12]}"
            previous.append(
                _KeyEntry(
                    kid=previous_kid,
                    key=previous_key,
                    overlap_until=overlap_until,
                    created_at=moment,
                )
            )
        return cls(
            active_kid=active_kid,
            active_key=active_key,
            previous=previous,
            overlap_days=overlap_days,
        )

    @classmethod
    def from_file(
        cls,
        path: Path,
        *,
        overlap_days: int = DEFAULT_OVERLAP_DAYS,
        now: datetime | None = None,
    ) -> McpSigningKeys | None:
        if not path.is_file():
            return None
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError as error:
            raise McpSigningKeyError("malformed_key", "cannot stat key file") from error
        if mode & 0o077:
            raise McpSigningKeyError(
                "insecure_permissions",
                f"{path.name} must be 0600 (got {mode:04o})",
            )
        if overlap_days < 0 or overlap_days > MAX_OVERLAP_DAYS:
            raise McpSigningKeyError("weak_overlap", f"overlap_days must be 0..{MAX_OVERLAP_DAYS}")
        try:
            text = path.read_text(encoding="utf-8")
            _reject_duplicate_json_keys(text)
            raw = json.loads(text)
        except McpSigningKeyError:
            raise
        except (OSError, json.JSONDecodeError) as error:
            raise McpSigningKeyError("malformed_key", "key file is malformed") from error
        if not isinstance(raw, dict) or raw.get("version") != 1:
            raise McpSigningKeyError("malformed_key", "unsupported key file version")
        moment = _now(now)
        active_raw = raw.get("active")
        if not isinstance(active_raw, dict):
            raise McpSigningKeyError("malformed_key", "key file missing active key")
        active_kid = active_raw.get("kid")
        if not isinstance(active_kid, str) or not active_kid:
            raise McpSigningKeyError("malformed_key", "active kid is required")
        active_created = active_raw.get("created_at")
        active_key = _private_jwk_from_material(active_raw.get("key"), label="active.key")
        if "public" in raw and raw["public"] is not None:
            public_block = raw["public"]
            if isinstance(public_block, dict):
                validate_public_jwk(public_block)
            elif isinstance(public_block, list):
                for item in public_block:
                    if isinstance(item, Mapping):
                        validate_public_jwk(item)
                    else:
                        raise McpSigningKeyError("malformed_key", "public JWKS entry invalid")
            else:
                raise McpSigningKeyError("malformed_key", "public JWKS block invalid")
        previous_entries: list[_KeyEntry] = []
        previous_raw = raw.get("previous", [])
        if previous_raw is None:
            previous_raw = []
        if isinstance(previous_raw, dict):
            previous_raw = [previous_raw]
        if not isinstance(previous_raw, list):
            raise McpSigningKeyError("malformed_key", "previous keys must be a list")
        for item in previous_raw:
            if not isinstance(item, dict):
                raise McpSigningKeyError("malformed_key", "previous key entry invalid")
            kid = item.get("kid")
            if not isinstance(kid, str) or not kid:
                raise McpSigningKeyError("malformed_key", "previous kid is required")
            key = _private_jwk_from_material(item.get("key"), label=f"previous[{kid}].key")
            overlap_until = (
                _parse_iso(item["overlap_until"], "overlap_until")
                if item.get("overlap_until") is not None
                else moment
            )
            if overlap_until - moment > timedelta(days=MAX_OVERLAP_DAYS):
                overlap_until = moment + timedelta(days=MAX_OVERLAP_DAYS)
            created_at = (
                _parse_iso(item["created_at"], "created_at")
                if item.get("created_at") is not None
                else None
            )
            previous_entries.append(
                _KeyEntry(
                    kid=kid,
                    key=key,
                    overlap_until=overlap_until,
                    created_at=created_at,
                )
            )
        active_entry_created = (
            _parse_iso(active_created, "active.created_at") if active_created is not None else None
        )
        keys = cls(
            active_kid=active_kid,
            active_key=active_key,
            previous=previous_entries,
            overlap_days=overlap_days,
        )
        keys._active = _KeyEntry(kid=active_kid, key=active_key, created_at=active_entry_created)
        return keys

    @classmethod
    def load(
        cls,
        product: str,
        config_dir: Path,
        *,
        server_mode: bool,
        env: Mapping[str, str] | None = None,
        overlap_days: int = DEFAULT_OVERLAP_DAYS,
        now: datetime | None = None,
    ) -> McpSigningKeys:
        """Family resolution: env > 0600 file > generate (desktop/local only)."""
        from_env = cls.from_env(product, env=env, overlap_days=overlap_days, now=now)
        if from_env is not None:
            return from_env
        path = config_dir / "mcp_signing_keys.json"
        from_file = cls.from_file(path, overlap_days=overlap_days, now=now)
        if from_file is not None:
            return from_file
        if server_mode:
            raise McpSigningKeyError(
                "missing_key",
                f"server mode requires configured MCP signing keys "
                f"({product}_MCP_SIGNING_KEY or {path.name})",
            )
        generated = cls.generate(overlap_days=overlap_days, now=now)
        generated.save_to_file(path, now=now)
        return generated


__all__ = [
    "DEFAULT_OVERLAP_DAYS",
    "JWKS_CACHE_CONTROL",
    "KEY_FILE_MODE",
    "MAX_OVERLAP_DAYS",
    "McpSigningKeys",
    "validate_public_jwk",
]
