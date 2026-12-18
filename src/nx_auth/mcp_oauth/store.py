"""OAuth MCP store protocols, test-only reference stores and epoch/restore.

Auth-kit owns the protocols and atomicity contracts; production products own
their Alembic schemas (plan 258 T2.3 / ADR-0088).  In-memory and SQLite
reference stores here are for tests only.  Every store method fails closed
with :class:`StoreUnavailable` on an outage — callers map that to 503/deny,
never a bypass.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from nx_auth.mcp_oauth.errors import EpochNotReady, StoreUnavailable

AuthCodeStatus = Literal["approved", "denied"]


def utc_now(now: datetime | None = None) -> datetime:
    return now if now is not None else datetime.now(UTC)


def _ts(value: datetime) -> float:
    return value.astimezone(UTC).timestamp()


def _dt(value: float) -> datetime:
    return datetime.fromtimestamp(value, UTC)


def hash_secret(value: str) -> str:
    """SHA-256 hex digest of an opaque token/code (only form stored at rest)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OAuthClientRecord:
    client_id: str
    name: str
    redirect_uris: tuple[str, ...]
    scopes: tuple[str, ...]
    grant_types: tuple[str, ...] = (
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
    )
    client_kind: str = "native"
    public: bool = True
    enabled: bool = True


@dataclass(frozen=True)
class AuthCodeRecord:
    code_hash: str
    client_id: str
    redirect_uri: str
    user_id: str
    scope: tuple[str, ...]
    resource: str
    code_challenge: str
    code_challenge_method: str
    issuer: str
    binding_id: str
    expires_at: datetime
    created_at: datetime
    used_at: datetime | None = None
    epoch: int = 1


@dataclass(frozen=True)
class DeviceCodeRecord:
    device_code_hash: str
    user_code_hash: str
    client_id: str
    scope: tuple[str, ...]
    resource: str
    issuer: str
    expires_at: datetime
    interval_seconds: int
    created_at: datetime
    status: Literal["pending", "approved", "denied", "consumed"] = "pending"
    user_id: str | None = None
    binding_id: str | None = None
    last_polled_at: datetime | None = None
    poll_attempts: int = 0
    failed_attempts: int = 0
    epoch: int = 1


@dataclass(frozen=True)
class DevicePollResult:
    status: Literal["invalid", "expired", "slow_down", "pending", "approved", "denied", "consumed"]
    record: DeviceCodeRecord | None
    interval_seconds: int


@dataclass(frozen=True)
class RefreshFamilyRecord:
    family_id: str
    user_id: str
    client_id: str
    binding_id: str
    scope: tuple[str, ...]
    resource: str
    issuer: str
    created_at: datetime
    absolute_expires_at: datetime
    expires_at: datetime
    current_token_hash: str
    token_hashes: tuple[str, ...]
    epoch: int
    revoked_at: datetime | None = None
    revoked_reason: str | None = None
    dpop_jkt: str | None = None


@dataclass(frozen=True)
class RotateResult:
    outcome: Literal["rotated", "reuse", "revoked", "expired", "invalid"]
    record: RefreshFamilyRecord | None


@dataclass(frozen=True)
class EpochReady:
    epoch: int
    bumped: bool = False
    initialized: bool = False


# ---------------------------------------------------------------------------
# Protocols
# ---------------------------------------------------------------------------


@runtime_checkable
class OAuthClientGrantStore(Protocol):
    def get_client(self, client_id: str) -> OAuthClientRecord | None: ...


@runtime_checkable
class AuthCodeStore(Protocol):
    def issue(self, record: AuthCodeRecord) -> None: ...

    def consume(self, code_hash: str, *, now: datetime) -> AuthCodeRecord | None: ...

    def get(self, code_hash: str) -> AuthCodeRecord | None: ...


@runtime_checkable
class DeviceCodeStore(Protocol):
    def create(self, record: DeviceCodeRecord) -> None: ...

    def get_by_user_code(self, user_code_hash: str) -> DeviceCodeRecord | None: ...

    def get_by_device_code(self, device_code_hash: str) -> DeviceCodeRecord | None: ...

    def decide(
        self,
        user_code_hash: str,
        *,
        status: AuthCodeStatus,
        user_id: str,
        binding_id: str,
        now: datetime,
    ) -> DeviceCodeRecord | None: ...

    def poll(self, device_code_hash: str, *, now: datetime) -> DevicePollResult: ...


@runtime_checkable
class RefreshFamilyStore(Protocol):
    def create(self, record: RefreshFamilyRecord) -> None: ...

    def get(self, family_id: str) -> RefreshFamilyRecord | None: ...

    def get_by_token_hash(self, token_hash: str) -> RefreshFamilyRecord | None: ...

    def rotate_if_current(
        self,
        family_id: str,
        *,
        expected_token_hash: str,
        new_token_hash: str,
        expires_at: datetime,
        now: datetime,
    ) -> RotateResult: ...

    def revoke(self, family_id: str, *, reason: str, now: datetime) -> bool: ...

    def revoke_for_user(self, user_id: str, *, reason: str, now: datetime) -> int: ...

    def revoke_for_epoch(self, epoch: int, *, reason: str, now: datetime) -> int: ...

    def list_for_user(self, user_id: str) -> tuple[RefreshFamilyRecord, ...]: ...

    def revoke_all(self, *, reason: str, now: datetime) -> int: ...


@runtime_checkable
class ReplayStore(Protocol):
    def claim(
        self,
        binding_id: str,
        jti: str,
        *,
        expires_at: datetime,
        now: datetime,
    ) -> bool: ...

    def is_claimed(self, binding_id: str, jti: str) -> bool: ...

    def purge_expired(self, *, now: datetime) -> int: ...


@runtime_checkable
class EpochStore(Protocol):
    def is_initialized(self) -> bool: ...

    def initialize(self, *, now: datetime) -> int: ...

    def current_epoch(self) -> int: ...

    def bump_epoch(self, reason: str, *, now: datetime | None = None) -> int: ...

    def restore_marker(self) -> str | None: ...

    def set_restore_marker(self, marker: str) -> None: ...


@runtime_checkable
class RevocationStore(Protocol):
    def revoke(
        self,
        kind: str,
        identifier: str,
        *,
        epoch: int | None = None,
    ) -> None: ...

    def is_revoked(
        self,
        kind: str,
        identifier: str,
        *,
        epoch: int | None = None,
    ) -> bool: ...

    def revoke_epoch(self, epoch: int) -> None: ...

    def is_epoch_revoked(self, epoch: int) -> bool: ...

    def revoke_all(
        self,
        reason: str = "restore",
        *,
        before_epoch: int | None = None,
    ) -> int: ...


# ---------------------------------------------------------------------------
# Allowlisted clients / CIMD hook / DCR off
# ---------------------------------------------------------------------------


class CimdResolver(Protocol):
    def resolve(self, client_id: str) -> OAuthClientRecord | None: ...


def _validate_client(record: OAuthClientRecord) -> OAuthClientRecord:
    if not record.client_id or not record.client_id.strip():
        raise ValueError("client_id is required")
    if not record.name.strip():
        raise ValueError("client name is required")
    if not record.scopes:
        raise ValueError("client scopes are required (no implicit all-scope grant)")
    if not record.grant_types:
        raise ValueError("client grant_types are required")
    if "*" in record.scopes or any("*" in scope or scope.endswith(".*") for scope in record.scopes):
        raise ValueError("wildcard scopes are forbidden")
    if len(set(record.scopes)) != len(record.scopes):
        raise ValueError("duplicate client scope")
    return record


class AllowlistedClientRegistry:
    """Allowlisted static clients; optional guarded CIMD hook; DCR is off."""

    def __init__(
        self,
        clients: Iterable[OAuthClientRecord] = (),
        *,
        cimd_resolver: CimdResolver | None = None,
        cimd_allowed_hosts: Iterable[str] | None = None,
    ) -> None:
        self._clients: dict[str, OAuthClientRecord] = {}
        for client in clients:
            self.register(client)
        self.cimd_resolver = cimd_resolver
        self.cimd_allowed_hosts = (
            frozenset(host.lower() for host in cimd_allowed_hosts)
            if cimd_allowed_hosts is not None
            else None
        )

    @property
    def dynamic_registration_enabled(self) -> bool:
        return False

    def register(self, record: OAuthClientRecord) -> None:
        validated = _validate_client(record)
        if validated.client_id in self._clients:
            raise ValueError(f"duplicate client_id {validated.client_id!r}")
        self._clients[validated.client_id] = validated

    def register_dynamic(self, record: OAuthClientRecord) -> None:
        del record
        from nx_auth.mcp_oauth.errors import DynamicClientRegistrationDisabled

        raise DynamicClientRegistrationDisabled()

    def list_clients(self) -> tuple[OAuthClientRecord, ...]:
        return tuple(self._clients.values())

    def get_client(self, client_id: str) -> OAuthClientRecord | None:
        if not isinstance(client_id, str) or not client_id:
            return None
        record = self._clients.get(client_id)
        if record is not None:
            return record if record.enabled else None
        if self.cimd_resolver is None or not client_id.startswith("https://"):
            return None
        if self.cimd_allowed_hosts is not None:
            from urllib.parse import urlsplit

            host = (urlsplit(client_id).hostname or "").lower()
            if host not in self.cimd_allowed_hosts:
                return None
        resolved = self.cimd_resolver.resolve(client_id)
        if resolved is None or not resolved.enabled:
            return None
        try:
            validated = _validate_client(resolved)
        except ValueError:
            return None
        if validated.client_id != client_id:
            return None
        return validated


# ---------------------------------------------------------------------------
# In-memory reference stores (tests / single process only)
# ---------------------------------------------------------------------------


class _OutageMixin:
    available: bool

    def _check(self) -> None:
        if not self.available:
            raise StoreUnavailable()


class InMemoryAuthCodeStore(_OutageMixin):
    def __init__(self) -> None:
        self.available = True
        self._records: dict[str, AuthCodeRecord] = {}
        self._lock = threading.Lock()

    def issue(self, record: AuthCodeRecord) -> None:
        self._check()
        with self._lock:
            if record.code_hash in self._records:
                raise ValueError("duplicate auth code")
            self._records[record.code_hash] = record

    def consume(self, code_hash: str, *, now: datetime) -> AuthCodeRecord | None:
        self._check()
        with self._lock:
            record = self._records.get(code_hash)
            if record is None or record.used_at is not None:
                return None
            if now >= record.expires_at:
                self._records.pop(code_hash, None)
                return None
            updated = replace(record, used_at=now)
            self._records[code_hash] = updated
            return updated

    def get(self, code_hash: str) -> AuthCodeRecord | None:
        self._check()
        with self._lock:
            return self._records.get(code_hash)


class InMemoryDeviceCodeStore(_OutageMixin):
    def __init__(self) -> None:
        self.available = True
        self._by_device: dict[str, DeviceCodeRecord] = {}
        self._by_user: dict[str, str] = {}
        self._lock = threading.Lock()

    def create(self, record: DeviceCodeRecord) -> None:
        self._check()
        with self._lock:
            if record.device_code_hash in self._by_device:
                raise ValueError("duplicate device code")
            if record.user_code_hash in self._by_user:
                raise ValueError("duplicate user code")
            self._by_device[record.device_code_hash] = record
            self._by_user[record.user_code_hash] = record.device_code_hash

    def get_by_user_code(self, user_code_hash: str) -> DeviceCodeRecord | None:
        self._check()
        with self._lock:
            device_hash = self._by_user.get(user_code_hash)
            return self._by_device.get(device_hash) if device_hash else None

    def get_by_device_code(self, device_code_hash: str) -> DeviceCodeRecord | None:
        self._check()
        with self._lock:
            return self._by_device.get(device_code_hash)

    def decide(
        self,
        user_code_hash: str,
        *,
        status: AuthCodeStatus,
        user_id: str,
        binding_id: str,
        now: datetime,
    ) -> DeviceCodeRecord | None:
        self._check()
        with self._lock:
            device_hash = self._by_user.get(user_code_hash)
            if device_hash is None:
                return None
            record = self._by_device.get(device_hash)
            if record is None or record.status != "pending" or now >= record.expires_at:
                return None
            updated = replace(record, status=status, user_id=user_id, binding_id=binding_id)
            self._by_device[device_hash] = updated
            return updated

    def poll(self, device_code_hash: str, *, now: datetime) -> DevicePollResult:
        self._check()
        with self._lock:
            record = self._by_device.get(device_code_hash)
            if record is None:
                return DevicePollResult("invalid", None, 0)
            if now >= record.expires_at:
                return DevicePollResult("expired", record, record.interval_seconds)
            if record.status == "denied":
                return DevicePollResult("denied", record, record.interval_seconds)
            if record.status == "consumed":
                return DevicePollResult("consumed", record, record.interval_seconds)
            if record.status == "approved":
                updated = replace(record, status="consumed")
                self._by_device[device_code_hash] = updated
                return DevicePollResult("approved", updated, record.interval_seconds)
            interval = record.interval_seconds
            if record.last_polled_at is not None:
                elapsed = (now - record.last_polled_at).total_seconds()
                if elapsed < interval:
                    interval += 5
                    updated = replace(
                        record,
                        interval_seconds=interval,
                        last_polled_at=now,
                        poll_attempts=record.poll_attempts + 1,
                    )
                    self._by_device[device_code_hash] = updated
                    return DevicePollResult("slow_down", updated, interval)
            updated = replace(
                record,
                last_polled_at=now,
                poll_attempts=record.poll_attempts + 1,
            )
            self._by_device[device_code_hash] = updated
            return DevicePollResult("pending", updated, interval)


class InMemoryRefreshFamilyStore(_OutageMixin):
    def __init__(self) -> None:
        self.available = True
        self._families: dict[str, RefreshFamilyRecord] = {}
        self._token_index: dict[str, str] = {}
        self._lock = threading.Lock()

    def create(self, record: RefreshFamilyRecord) -> None:
        self._check()
        with self._lock:
            if record.family_id in self._families:
                raise ValueError("duplicate refresh family")
            if record.current_token_hash in self._token_index:
                raise ValueError("duplicate refresh token")
            self._families[record.family_id] = record
            for token_hash in record.token_hashes:
                self._token_index[token_hash] = record.family_id

    def get(self, family_id: str) -> RefreshFamilyRecord | None:
        self._check()
        with self._lock:
            return self._families.get(family_id)

    def get_by_token_hash(self, token_hash: str) -> RefreshFamilyRecord | None:
        self._check()
        with self._lock:
            family_id = self._token_index.get(token_hash)
            return self._families.get(family_id) if family_id else None

    def rotate_if_current(
        self,
        family_id: str,
        *,
        expected_token_hash: str,
        new_token_hash: str,
        expires_at: datetime,
        now: datetime,
    ) -> RotateResult:
        self._check()
        with self._lock:
            record = self._families.get(family_id)
            if record is None:
                return RotateResult("invalid", None)
            if record.revoked_at is not None:
                return RotateResult("revoked", record)
            if (
                expected_token_hash not in record.token_hashes
                and expected_token_hash != record.current_token_hash
            ):
                return RotateResult("invalid", record)
            if expected_token_hash != record.current_token_hash:
                # Reuse of an already-rotated token: the caller revokes the family.
                return RotateResult("reuse", record)
            if now >= record.absolute_expires_at or now >= record.expires_at:
                return RotateResult("expired", record)
            if new_token_hash in self._token_index:
                raise ValueError("duplicate refresh token")
            updated = replace(
                record,
                current_token_hash=new_token_hash,
                token_hashes=(*record.token_hashes, new_token_hash),
                expires_at=expires_at,
            )
            self._families[family_id] = updated
            self._token_index[new_token_hash] = family_id
            return RotateResult("rotated", updated)

    def revoke(self, family_id: str, *, reason: str, now: datetime) -> bool:
        self._check()
        with self._lock:
            record = self._families.get(family_id)
            if record is None or record.revoked_at is not None:
                return False
            self._families[family_id] = replace(record, revoked_at=now, revoked_reason=reason)
            return True

    def revoke_for_user(self, user_id: str, *, reason: str, now: datetime) -> int:
        self._check()
        with self._lock:
            count = 0
            for family_id, record in list(self._families.items()):
                if record.user_id == user_id and record.revoked_at is None:
                    self._families[family_id] = replace(
                        record, revoked_at=now, revoked_reason=reason
                    )
                    count += 1
            return count

    def revoke_for_epoch(self, epoch: int, *, reason: str, now: datetime) -> int:
        self._check()
        with self._lock:
            count = 0
            for family_id, record in list(self._families.items()):
                if record.epoch == epoch and record.revoked_at is None:
                    self._families[family_id] = replace(
                        record, revoked_at=now, revoked_reason=reason
                    )
                    count += 1
            return count

    def list_for_user(self, user_id: str) -> tuple[RefreshFamilyRecord, ...]:
        self._check()
        with self._lock:
            return tuple(record for record in self._families.values() if record.user_id == user_id)

    def revoke_all(self, *, reason: str, now: datetime) -> int:
        self._check()
        with self._lock:
            count = 0
            for family_id, record in list(self._families.items()):
                if record.revoked_at is None:
                    self._families[family_id] = replace(
                        record, revoked_at=now, revoked_reason=reason
                    )
                    count += 1
            return count


class InMemoryReplayStore(_OutageMixin):
    def __init__(self) -> None:
        self.available = True
        self._claims: dict[tuple[str, str], datetime] = {}
        self._lock = threading.Lock()

    def claim(
        self,
        binding_id: str,
        jti: str,
        *,
        expires_at: datetime,
        now: datetime,
    ) -> bool:
        self._check()
        with self._lock:
            self._claims = {key: expiry for key, expiry in self._claims.items() if expiry > now}
            key = (binding_id, jti)
            if key in self._claims:
                return False
            self._claims[key] = expires_at
            return True

    def is_claimed(self, binding_id: str, jti: str) -> bool:
        self._check()
        with self._lock:
            return (binding_id, jti) in self._claims

    def purge_expired(self, *, now: datetime) -> int:
        self._check()
        with self._lock:
            expired = [key for key, expiry in self._claims.items() if expiry <= now]
            for key in expired:
                del self._claims[key]
            return len(expired)


class InMemoryEpochStore(_OutageMixin):
    def __init__(self) -> None:
        self.available = True
        self._initialized = False
        self._epoch = 0
        self._marker: str | None = None
        self._lock = threading.Lock()

    def is_initialized(self) -> bool:
        self._check()
        with self._lock:
            return self._initialized

    def initialize(self, *, now: datetime) -> int:
        self._check()
        del now
        with self._lock:
            if self._initialized:
                return self._epoch
            self._initialized = True
            self._epoch = 1
            return self._epoch

    def current_epoch(self) -> int:
        self._check()
        with self._lock:
            if not self._initialized:
                raise EpochNotReady("epoch store uninitialized")
            return self._epoch

    def bump_epoch(self, reason: str, *, now: datetime | None = None) -> int:
        self._check()
        del reason, now
        with self._lock:
            if not self._initialized:
                raise EpochNotReady("epoch store uninitialized")
            self._epoch += 1
            return self._epoch

    def restore_marker(self) -> str | None:
        self._check()
        with self._lock:
            return self._marker

    def set_restore_marker(self, marker: str) -> None:
        self._check()
        with self._lock:
            self._marker = marker


class InMemoryRevocationStore(_OutageMixin):
    def __init__(self) -> None:
        self.available = True
        self._entries: set[tuple[str, str]] = set()
        self._epochs: set[int] = set()
        self._all_revoked = False
        self._revoked_before_epoch: int | None = None
        self._lock = threading.Lock()

    def revoke(self, kind: str, identifier: str, *, epoch: int | None = None) -> None:
        self._check()
        del epoch
        with self._lock:
            self._entries.add((kind, identifier))

    def is_revoked(self, kind: str, identifier: str, *, epoch: int | None = None) -> bool:
        self._check()
        with self._lock:
            if (kind, identifier) in self._entries:
                return True
            if self._all_revoked:
                return True
            if epoch is None:
                return False
            if epoch in self._epochs:
                return True
            return bool(
                self._revoked_before_epoch is not None and epoch < self._revoked_before_epoch
            )

    def revoke_epoch(self, epoch: int) -> None:
        self._check()
        with self._lock:
            self._epochs.add(epoch)

    def is_epoch_revoked(self, epoch: int) -> bool:
        self._check()
        with self._lock:
            if epoch in self._epochs:
                return True
            if self._revoked_before_epoch is not None and epoch < self._revoked_before_epoch:
                return True
            return self._all_revoked

    def revoke_all(self, reason: str = "restore", *, before_epoch: int | None = None) -> int:
        self._check()
        del reason
        with self._lock:
            if before_epoch is None:
                count = len(self._entries) + len(self._epochs) + 1
                self._all_revoked = True
                return count
            previous = self._revoked_before_epoch or 0
            self._revoked_before_epoch = max(previous, before_epoch)
            count = sum(1 for epoch in self._epochs if epoch < before_epoch)
            return max(count, before_epoch - previous)


class InMemoryOAuthStores:
    """Aggregate of all in-memory reference stores (tests only)."""

    def __init__(self) -> None:
        self.clients = AllowlistedClientRegistry()
        self.auth_codes = InMemoryAuthCodeStore()
        self.device_codes = InMemoryDeviceCodeStore()
        self.refresh_families = InMemoryRefreshFamilyStore()
        self.replay = InMemoryReplayStore()
        self.epochs = InMemoryEpochStore()
        self.revocations = InMemoryRevocationStore()

    def set_available(self, available: bool) -> None:
        for item in (
            self.auth_codes,
            self.device_codes,
            self.refresh_families,
            self.replay,
            self.epochs,
            self.revocations,
        ):
            item.available = available


# ---------------------------------------------------------------------------
# SQLite reference stores (tests only; no production schema)
# ---------------------------------------------------------------------------


def _encode_scope(scope: Iterable[str]) -> str:
    return json.dumps(list(scope))


def _decode_scope(raw: str) -> tuple[str, ...]:
    data = json.loads(raw)
    return tuple(str(item) for item in data)


class _SqliteBase:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self.available = True
        self._lock = threading.RLock()
        try:
            self._conn = sqlite3.connect(
                self.path,
                timeout=30.0,
                isolation_level=None,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA busy_timeout=30000")
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error as error:
            raise StoreUnavailable(f"sqlite store unavailable: {error}") from error

    def close(self) -> None:
        with contextlib.suppress(sqlite3.Error):  # pragma: no cover - best effort
            self._conn.close()

    def _check(self) -> None:
        if not self.available:
            raise StoreUnavailable()

    def _ensure_schema(self, statements: Iterable[str]) -> None:
        with self._lock:
            try:
                for statement in statements:
                    self._conn.execute(statement)
            except sqlite3.Error as error:
                raise StoreUnavailable(f"sqlite schema unavailable: {error}") from error


class SqliteAuthCodeStore(_SqliteBase):
    def __init__(self, path: str | Path) -> None:
        super().__init__(path)
        self._ensure_schema(
            (
                "CREATE TABLE IF NOT EXISTS mcp_auth_codes ("
                "code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL,"
                "redirect_uri TEXT NOT NULL, user_id TEXT NOT NULL,"
                "scope TEXT NOT NULL, resource TEXT NOT NULL,"
                "code_challenge TEXT NOT NULL, code_challenge_method TEXT NOT NULL,"
                "issuer TEXT NOT NULL, binding_id TEXT NOT NULL,"
                "expires_at REAL NOT NULL, created_at REAL NOT NULL,"
                "used_at REAL, epoch INTEGER NOT NULL DEFAULT 1)",
            )
        )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AuthCodeRecord:
        return AuthCodeRecord(
            code_hash=str(row["code_hash"]),
            client_id=str(row["client_id"]),
            redirect_uri=str(row["redirect_uri"]),
            user_id=str(row["user_id"]),
            scope=_decode_scope(str(row["scope"])),
            resource=str(row["resource"]),
            code_challenge=str(row["code_challenge"]),
            code_challenge_method=str(row["code_challenge_method"]),
            issuer=str(row["issuer"]),
            binding_id=str(row["binding_id"]),
            expires_at=_dt(float(row["expires_at"])),
            created_at=_dt(float(row["created_at"])),
            used_at=_dt(float(row["used_at"])) if row["used_at"] is not None else None,
            epoch=int(row["epoch"]),
        )

    def issue(self, record: AuthCodeRecord) -> None:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO mcp_auth_codes (code_hash, client_id, redirect_uri, "
                    "user_id, scope, resource, code_challenge, code_challenge_method, "
                    "issuer, binding_id, expires_at, created_at, used_at, epoch) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        record.code_hash,
                        record.client_id,
                        record.redirect_uri,
                        record.user_id,
                        _encode_scope(record.scope),
                        record.resource,
                        record.code_challenge,
                        record.code_challenge_method,
                        record.issuer,
                        record.binding_id,
                        _ts(record.expires_at),
                        _ts(record.created_at),
                        _ts(record.used_at) if record.used_at is not None else None,
                        record.epoch,
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError as error:
                self._conn.execute("ROLLBACK")
                raise ValueError("duplicate auth code") from error
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def _rollback_quietly(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._conn.execute("ROLLBACK")

    def consume(self, code_hash: str, *, now: datetime) -> AuthCodeRecord | None:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute(
                    "SELECT * FROM mcp_auth_codes WHERE code_hash=?", (code_hash,)
                ).fetchone()
                if row is None or row["used_at"] is not None:
                    self._conn.execute("ROLLBACK")
                    return None
                if now >= _dt(float(row["expires_at"])):
                    self._conn.execute("DELETE FROM mcp_auth_codes WHERE code_hash=?", (code_hash,))
                    self._conn.execute("COMMIT")
                    return None
                cursor = self._conn.execute(
                    "UPDATE mcp_auth_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL",
                    (_ts(now), code_hash),
                )
                if cursor.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    return None
                row = self._conn.execute(
                    "SELECT * FROM mcp_auth_codes WHERE code_hash=?", (code_hash,)
                ).fetchone()
                self._conn.execute("COMMIT")
                return self._row_to_record(row) if row is not None else None
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def get(self, code_hash: str) -> AuthCodeRecord | None:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT * FROM mcp_auth_codes WHERE code_hash=?", (code_hash,)
                ).fetchone()
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error
            return self._row_to_record(row) if row is not None else None


class SqliteDeviceCodeStore(_SqliteBase):
    def __init__(self, path: str | Path) -> None:
        super().__init__(path)
        self._ensure_schema(
            (
                "CREATE TABLE IF NOT EXISTS mcp_device_codes ("
                "device_code_hash TEXT PRIMARY KEY, user_code_hash TEXT NOT NULL UNIQUE,"
                "client_id TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL,"
                "issuer TEXT NOT NULL, expires_at REAL NOT NULL,"
                "interval_seconds INTEGER NOT NULL, created_at REAL NOT NULL,"
                "status TEXT NOT NULL, user_id TEXT, binding_id TEXT,"
                "last_polled_at REAL, poll_attempts INTEGER NOT NULL DEFAULT 0,"
                "failed_attempts INTEGER NOT NULL DEFAULT 0,"
                "epoch INTEGER NOT NULL DEFAULT 1)",
            )
        )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> DeviceCodeRecord:
        return DeviceCodeRecord(
            device_code_hash=str(row["device_code_hash"]),
            user_code_hash=str(row["user_code_hash"]),
            client_id=str(row["client_id"]),
            scope=_decode_scope(str(row["scope"])),
            resource=str(row["resource"]),
            issuer=str(row["issuer"]),
            expires_at=_dt(float(row["expires_at"])),
            interval_seconds=int(row["interval_seconds"]),
            created_at=_dt(float(row["created_at"])),
            status=row["status"],
            user_id=str(row["user_id"]) if row["user_id"] is not None else None,
            binding_id=str(row["binding_id"]) if row["binding_id"] is not None else None,
            last_polled_at=(
                _dt(float(row["last_polled_at"])) if row["last_polled_at"] is not None else None
            ),
            poll_attempts=int(row["poll_attempts"]),
            failed_attempts=int(row["failed_attempts"]),
            epoch=int(row["epoch"]),
        )

    def create(self, record: DeviceCodeRecord) -> None:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO mcp_device_codes (device_code_hash, user_code_hash, "
                    "client_id, scope, resource, issuer, expires_at, interval_seconds, "
                    "created_at, status, user_id, binding_id, last_polled_at, "
                    "poll_attempts, failed_attempts, epoch) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        record.device_code_hash,
                        record.user_code_hash,
                        record.client_id,
                        _encode_scope(record.scope),
                        record.resource,
                        record.issuer,
                        _ts(record.expires_at),
                        record.interval_seconds,
                        _ts(record.created_at),
                        record.status,
                        record.user_id,
                        record.binding_id,
                        _ts(record.last_polled_at) if record.last_polled_at else None,
                        record.poll_attempts,
                        record.failed_attempts,
                        record.epoch,
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError as error:
                self._rollback_quietly()
                raise ValueError("duplicate device code") from error
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def _rollback_quietly(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._conn.execute("ROLLBACK")

    def get_by_user_code(self, user_code_hash: str) -> DeviceCodeRecord | None:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT * FROM mcp_device_codes WHERE user_code_hash=?",
                    (user_code_hash,),
                ).fetchone()
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error
            return self._row_to_record(row) if row is not None else None

    def get_by_device_code(self, device_code_hash: str) -> DeviceCodeRecord | None:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT * FROM mcp_device_codes WHERE device_code_hash=?",
                    (device_code_hash,),
                ).fetchone()
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error
            return self._row_to_record(row) if row is not None else None

    def decide(
        self,
        user_code_hash: str,
        *,
        status: AuthCodeStatus,
        user_id: str,
        binding_id: str,
        now: datetime,
    ) -> DeviceCodeRecord | None:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute(
                    "SELECT * FROM mcp_device_codes WHERE user_code_hash=?",
                    (user_code_hash,),
                ).fetchone()
                if (
                    row is None
                    or row["status"] != "pending"
                    or now >= _dt(float(row["expires_at"]))
                ):
                    self._conn.execute("ROLLBACK")
                    return None
                self._conn.execute(
                    "UPDATE mcp_device_codes SET status=?, user_id=?, binding_id=? "
                    "WHERE user_code_hash=? AND status='pending'",
                    (status, user_id, binding_id, user_code_hash),
                )
                updated = self._conn.execute(
                    "SELECT * FROM mcp_device_codes WHERE user_code_hash=?",
                    (user_code_hash,),
                ).fetchone()
                self._conn.execute("COMMIT")
                return self._row_to_record(updated) if updated is not None else None
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def poll(self, device_code_hash: str, *, now: datetime) -> DevicePollResult:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute(
                    "SELECT * FROM mcp_device_codes WHERE device_code_hash=?",
                    (device_code_hash,),
                ).fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    return DevicePollResult("invalid", None, 0)
                record = self._row_to_record(row)
                if now >= record.expires_at:
                    self._conn.execute("COMMIT")
                    return DevicePollResult("expired", record, record.interval_seconds)
                if record.status in ("denied", "consumed"):
                    self._conn.execute("COMMIT")
                    return DevicePollResult(record.status, record, record.interval_seconds)
                if record.status == "approved":
                    self._conn.execute(
                        "UPDATE mcp_device_codes SET status='consumed' "
                        "WHERE device_code_hash=? AND status='approved'",
                        (device_code_hash,),
                    )
                    self._conn.execute("COMMIT")
                    return DevicePollResult(
                        "approved",
                        replace(record, status="consumed"),
                        record.interval_seconds,
                    )
                interval = record.interval_seconds
                too_fast = False
                if record.last_polled_at is not None:
                    elapsed = (now - record.last_polled_at).total_seconds()
                    too_fast = elapsed < interval
                if too_fast:
                    interval += 5
                    self._conn.execute(
                        "UPDATE mcp_device_codes SET interval_seconds=?, "
                        "last_polled_at=?, poll_attempts=poll_attempts+1 "
                        "WHERE device_code_hash=?",
                        (interval, _ts(now), device_code_hash),
                    )
                    self._conn.execute("COMMIT")
                    updated = replace(
                        record,
                        interval_seconds=interval,
                        last_polled_at=now,
                        poll_attempts=record.poll_attempts + 1,
                    )
                    return DevicePollResult("slow_down", updated, interval)
                self._conn.execute(
                    "UPDATE mcp_device_codes SET last_polled_at=?, "
                    "poll_attempts=poll_attempts+1 WHERE device_code_hash=?",
                    (_ts(now), device_code_hash),
                )
                self._conn.execute("COMMIT")
                updated = replace(
                    record,
                    last_polled_at=now,
                    poll_attempts=record.poll_attempts + 1,
                )
                return DevicePollResult("pending", updated, interval)
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error


class SqliteRefreshFamilyStore(_SqliteBase):
    def __init__(self, path: str | Path) -> None:
        super().__init__(path)
        self._ensure_schema(
            (
                "CREATE TABLE IF NOT EXISTS mcp_refresh_families ("
                "family_id TEXT PRIMARY KEY, user_id TEXT NOT NULL,"
                "client_id TEXT NOT NULL, binding_id TEXT NOT NULL,"
                "scope TEXT NOT NULL, resource TEXT NOT NULL, issuer TEXT NOT NULL,"
                "created_at REAL NOT NULL, absolute_expires_at REAL NOT NULL,"
                "expires_at REAL NOT NULL, current_token_hash TEXT NOT NULL,"
                "epoch INTEGER NOT NULL, revoked_at REAL, revoked_reason TEXT,"
                "dpop_jkt TEXT)",
                "CREATE TABLE IF NOT EXISTS mcp_refresh_tokens ("
                "token_hash TEXT PRIMARY KEY, family_id TEXT NOT NULL)",
            )
        )

    def _row_record(self, family_id: str) -> RefreshFamilyRecord | None:
        row = self._conn.execute(
            "SELECT * FROM mcp_refresh_families WHERE family_id=?", (family_id,)
        ).fetchone()
        if row is None:
            return None
        tokens = self._conn.execute(
            "SELECT token_hash FROM mcp_refresh_tokens WHERE family_id=? ORDER BY rowid",
            (family_id,),
        ).fetchall()
        return RefreshFamilyRecord(
            family_id=str(row["family_id"]),
            user_id=str(row["user_id"]),
            client_id=str(row["client_id"]),
            binding_id=str(row["binding_id"]),
            scope=_decode_scope(str(row["scope"])),
            resource=str(row["resource"]),
            issuer=str(row["issuer"]),
            created_at=_dt(float(row["created_at"])),
            absolute_expires_at=_dt(float(row["absolute_expires_at"])),
            expires_at=_dt(float(row["expires_at"])),
            current_token_hash=str(row["current_token_hash"]),
            token_hashes=tuple(str(item["token_hash"]) for item in tokens),
            epoch=int(row["epoch"]),
            revoked_at=_dt(float(row["revoked_at"])) if row["revoked_at"] is not None else None,
            revoked_reason=(
                str(row["revoked_reason"]) if row["revoked_reason"] is not None else None
            ),
            dpop_jkt=str(row["dpop_jkt"]) if row["dpop_jkt"] is not None else None,
        )

    def create(self, record: RefreshFamilyRecord) -> None:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT INTO mcp_refresh_families (family_id, user_id, client_id, "
                    "binding_id, scope, resource, issuer, created_at, "
                    "absolute_expires_at, expires_at, current_token_hash, epoch, "
                    "revoked_at, revoked_reason, dpop_jkt) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        record.family_id,
                        record.user_id,
                        record.client_id,
                        record.binding_id,
                        _encode_scope(record.scope),
                        record.resource,
                        record.issuer,
                        _ts(record.created_at),
                        _ts(record.absolute_expires_at),
                        _ts(record.expires_at),
                        record.current_token_hash,
                        record.epoch,
                        _ts(record.revoked_at) if record.revoked_at else None,
                        record.revoked_reason,
                        record.dpop_jkt,
                    ),
                )
                for token_hash in record.token_hashes:
                    self._conn.execute(
                        "INSERT INTO mcp_refresh_tokens (token_hash, family_id) VALUES (?,?)",
                        (token_hash, record.family_id),
                    )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError as error:
                self._rollback_quietly()
                raise ValueError("duplicate refresh family/token") from error
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def _rollback_quietly(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._conn.execute("ROLLBACK")

    def get(self, family_id: str) -> RefreshFamilyRecord | None:
        self._check()
        with self._lock:
            try:
                return self._row_record(family_id)
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error

    def get_by_token_hash(self, token_hash: str) -> RefreshFamilyRecord | None:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT family_id FROM mcp_refresh_tokens WHERE token_hash=?",
                    (token_hash,),
                ).fetchone()
                if row is None:
                    return None
                return self._row_record(str(row["family_id"]))
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error

    def rotate_if_current(
        self,
        family_id: str,
        *,
        expected_token_hash: str,
        new_token_hash: str,
        expires_at: datetime,
        now: datetime,
    ) -> RotateResult:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                record = self._row_record(family_id)
                if record is None:
                    self._conn.execute("ROLLBACK")
                    return RotateResult("invalid", None)
                if record.revoked_at is not None:
                    self._conn.execute("COMMIT")
                    return RotateResult("revoked", record)
                if expected_token_hash not in record.token_hashes:
                    self._conn.execute("COMMIT")
                    return RotateResult("invalid", record)
                if expected_token_hash != record.current_token_hash:
                    self._conn.execute("COMMIT")
                    return RotateResult("reuse", record)
                if now >= record.absolute_expires_at or now >= record.expires_at:
                    self._conn.execute("COMMIT")
                    return RotateResult("expired", record)
                cursor = self._conn.execute(
                    "UPDATE mcp_refresh_families SET current_token_hash=?, expires_at=? "
                    "WHERE family_id=? AND current_token_hash=? AND revoked_at IS NULL",
                    (new_token_hash, _ts(expires_at), family_id, expected_token_hash),
                )
                if cursor.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    return RotateResult("reuse", record)
                self._conn.execute(
                    "INSERT INTO mcp_refresh_tokens (token_hash, family_id) VALUES (?,?)",
                    (new_token_hash, family_id),
                )
                updated = self._row_record(family_id)
                self._conn.execute("COMMIT")
                assert updated is not None
                return RotateResult("rotated", updated)
            except sqlite3.IntegrityError as error:
                self._rollback_quietly()
                raise ValueError("duplicate refresh token") from error
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def revoke(self, family_id: str, *, reason: str, now: datetime) -> bool:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                cursor = self._conn.execute(
                    "UPDATE mcp_refresh_families SET revoked_at=?, revoked_reason=? "
                    "WHERE family_id=? AND revoked_at IS NULL",
                    (_ts(now), reason, family_id),
                )
                self._conn.execute("COMMIT")
                return cursor.rowcount == 1
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def revoke_for_user(self, user_id: str, *, reason: str, now: datetime) -> int:
        return self._revoke_where("user_id=?", (user_id,), reason, now)

    def revoke_for_epoch(self, epoch: int, *, reason: str, now: datetime) -> int:
        return self._revoke_where("epoch=?", (epoch,), reason, now)

    def _revoke_where(
        self,
        clause: str,
        params: tuple[Any, ...],
        reason: str,
        now: datetime,
    ) -> int:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                cursor = self._conn.execute(
                    f"UPDATE mcp_refresh_families SET revoked_at=?, revoked_reason=? "
                    f"WHERE {clause} AND revoked_at IS NULL",
                    (_ts(now), reason, *params),
                )
                self._conn.execute("COMMIT")
                return int(cursor.rowcount)
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def list_for_user(self, user_id: str) -> tuple[RefreshFamilyRecord, ...]:
        self._check()
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT family_id FROM mcp_refresh_families WHERE user_id=?",
                    (user_id,),
                ).fetchall()
                records = [self._row_record(str(row["family_id"])) for row in rows]
                return tuple(record for record in records if record is not None)
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error

    def revoke_all(self, *, reason: str, now: datetime) -> int:
        return self._revoke_where("1=1", (), reason, now)


class SqliteReplayStore(_SqliteBase):
    def __init__(self, path: str | Path) -> None:
        super().__init__(path)
        self._ensure_schema(
            (
                "CREATE TABLE IF NOT EXISTS mcp_replay_claims ("
                "binding_id TEXT NOT NULL, jti TEXT NOT NULL, expires_at REAL NOT NULL,"
                "PRIMARY KEY (binding_id, jti))",
            )
        )

    def claim(
        self,
        binding_id: str,
        jti: str,
        *,
        expires_at: datetime,
        now: datetime,
    ) -> bool:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "DELETE FROM mcp_replay_claims WHERE binding_id=? AND jti=? AND expires_at<=?",
                    (binding_id, jti, _ts(now)),
                )
                cursor = self._conn.execute(
                    "INSERT OR IGNORE INTO mcp_replay_claims "
                    "(binding_id, jti, expires_at) VALUES (?,?,?)",
                    (binding_id, jti, _ts(expires_at)),
                )
                claimed = cursor.rowcount == 1
                self._conn.execute("COMMIT")
                return claimed
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def _rollback_quietly(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._conn.execute("ROLLBACK")

    def is_claimed(self, binding_id: str, jti: str) -> bool:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT 1 FROM mcp_replay_claims WHERE binding_id=? AND jti=?",
                    (binding_id, jti),
                ).fetchone()
                return row is not None
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error

    def purge_expired(self, *, now: datetime) -> int:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                cursor = self._conn.execute(
                    "DELETE FROM mcp_replay_claims WHERE expires_at<=?", (_ts(now),)
                )
                self._conn.execute("COMMIT")
                return int(cursor.rowcount)
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error


class SqliteEpochStore(_SqliteBase):
    def __init__(self, path: str | Path) -> None:
        super().__init__(path)
        self._ensure_schema(
            (
                "CREATE TABLE IF NOT EXISTS mcp_epoch_state ("
                "id INTEGER PRIMARY KEY CHECK (id=1), epoch INTEGER NOT NULL,"
                "restore_marker TEXT, reason TEXT)",
            )
        )

    def _rollback_quietly(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._conn.execute("ROLLBACK")

    def is_initialized(self) -> bool:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute("SELECT 1 FROM mcp_epoch_state WHERE id=1").fetchone()
                return row is not None
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error

    def initialize(self, *, now: datetime) -> int:
        self._check()
        del now
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute("SELECT epoch FROM mcp_epoch_state WHERE id=1").fetchone()
                if row is None:
                    self._conn.execute(
                        "INSERT INTO mcp_epoch_state (id, epoch, restore_marker, reason) "
                        "VALUES (1, 1, NULL, 'initialized')"
                    )
                    epoch = 1
                else:
                    epoch = int(row["epoch"])
                self._conn.execute("COMMIT")
                return epoch
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def current_epoch(self) -> int:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute("SELECT epoch FROM mcp_epoch_state WHERE id=1").fetchone()
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error
            if row is None:
                raise EpochNotReady("epoch store uninitialized")
            return int(row["epoch"])

    def bump_epoch(self, reason: str, *, now: datetime | None = None) -> int:
        self._check()
        del now
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute("SELECT epoch FROM mcp_epoch_state WHERE id=1").fetchone()
                if row is None:
                    self._conn.execute("ROLLBACK")
                    raise EpochNotReady("epoch store uninitialized")
                epoch = int(row["epoch"]) + 1
                self._conn.execute(
                    "UPDATE mcp_epoch_state SET epoch=?, reason=? WHERE id=1",
                    (epoch, reason),
                )
                self._conn.execute("COMMIT")
                return epoch
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def restore_marker(self) -> str | None:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT restore_marker FROM mcp_epoch_state WHERE id=1"
                ).fetchone()
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error
            if row is None or row["restore_marker"] is None:
                return None
            return str(row["restore_marker"])

    def set_restore_marker(self, marker: str) -> None:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "UPDATE mcp_epoch_state SET restore_marker=? WHERE id=1", (marker,)
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error


class SqliteRevocationStore(_SqliteBase):
    def __init__(self, path: str | Path) -> None:
        super().__init__(path)
        self._ensure_schema(
            (
                "CREATE TABLE IF NOT EXISTS mcp_revocations ("
                "kind TEXT NOT NULL, identifier TEXT NOT NULL,"
                "PRIMARY KEY (kind, identifier))",
                "CREATE TABLE IF NOT EXISTS mcp_revoked_epochs (epoch INTEGER PRIMARY KEY)",
                "CREATE TABLE IF NOT EXISTS mcp_revocation_meta ("
                "id INTEGER PRIMARY KEY CHECK (id=1), all_revoked INTEGER NOT NULL "
                "DEFAULT 0, revoked_before_epoch INTEGER)",
            )
        )
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT OR IGNORE INTO mcp_revocation_meta "
                    "(id, all_revoked, revoked_before_epoch) VALUES (1, 0, NULL)"
                )
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error

    def _rollback_quietly(self) -> None:
        with contextlib.suppress(sqlite3.Error):
            self._conn.execute("ROLLBACK")

    def revoke(self, kind: str, identifier: str, *, epoch: int | None = None) -> None:
        self._check()
        del epoch
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT OR IGNORE INTO mcp_revocations (kind, identifier) VALUES (?,?)",
                    (kind, identifier),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def is_revoked(self, kind: str, identifier: str, *, epoch: int | None = None) -> bool:
        self._check()
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT 1 FROM mcp_revocations WHERE kind=? AND identifier=?",
                    (kind, identifier),
                ).fetchone()
                if row is not None:
                    return True
                meta = self._conn.execute(
                    "SELECT all_revoked, revoked_before_epoch FROM mcp_revocation_meta WHERE id=1"
                ).fetchone()
                all_revoked = bool(meta["all_revoked"]) if meta is not None else False
                before = (
                    int(meta["revoked_before_epoch"])
                    if meta is not None and meta["revoked_before_epoch"] is not None
                    else None
                )
                if epoch is None:
                    return all_revoked
                if all_revoked:
                    return True
                if before is not None and epoch < before:
                    return True
                epoch_row = self._conn.execute(
                    "SELECT 1 FROM mcp_revoked_epochs WHERE epoch=?", (epoch,)
                ).fetchone()
                return epoch_row is not None
            except sqlite3.Error as error:
                raise StoreUnavailable(str(error)) from error

    def revoke_epoch(self, epoch: int) -> None:
        self._check()
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    "INSERT OR IGNORE INTO mcp_revoked_epochs (epoch) VALUES (?)", (epoch,)
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error

    def is_epoch_revoked(self, epoch: int) -> bool:
        self._check()
        return self.is_revoked("epoch", str(epoch), epoch=epoch)

    def revoke_all(self, reason: str = "restore", *, before_epoch: int | None = None) -> int:
        self._check()
        del reason
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                if before_epoch is None:
                    cursor = self._conn.execute(
                        "UPDATE mcp_revocation_meta SET all_revoked=1 WHERE id=1"
                    )
                    self._conn.execute("COMMIT")
                    return int(cursor.rowcount)
                meta = self._conn.execute(
                    "SELECT revoked_before_epoch FROM mcp_revocation_meta WHERE id=1"
                ).fetchone()
                previous = (
                    int(meta["revoked_before_epoch"])
                    if meta is not None and meta["revoked_before_epoch"] is not None
                    else 0
                )
                bound = max(previous, before_epoch)
                self._conn.execute(
                    "UPDATE mcp_revocation_meta SET revoked_before_epoch=? WHERE id=1",
                    (bound,),
                )
                self._conn.execute("COMMIT")
                return max(bound - previous, 0)
            except sqlite3.Error as error:
                self._rollback_quietly()
                raise StoreUnavailable(str(error)) from error


class SqliteOAuthStores:
    """Aggregate reference SQLite stores (tests only; no production schema)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path) if str(path) != ":memory:" else path
        self.clients = AllowlistedClientRegistry()
        self.auth_codes = SqliteAuthCodeStore(path)
        self.device_codes = SqliteDeviceCodeStore(path)
        self.refresh_families = SqliteRefreshFamilyStore(path)
        self.replay = SqliteReplayStore(path)
        self.epochs = SqliteEpochStore(path)
        self.revocations = SqliteRevocationStore(path)

    def close(self) -> None:
        for item in (
            self.auth_codes,
            self.device_codes,
            self.refresh_families,
            self.replay,
            self.epochs,
            self.revocations,
        ):
            item.close()


# ---------------------------------------------------------------------------
# ensure_epoch_ready — boot/serve gate and restore protocol
# ---------------------------------------------------------------------------


def _probe_ready_stores(
    revocation_store: RevocationStore,
    replay_store: ReplayStore | None,
    *,
    epoch: int,
) -> None:
    try:
        revocation_store.is_epoch_revoked(epoch)
        if replay_store is not None:
            replay_store.is_claimed("epoch-probe", f"epoch-{epoch}")
    except StoreUnavailable:
        raise
    except Exception as error:
        raise StoreUnavailable(f"boot store probe unavailable: {error}") from error


def ensure_epoch_ready(
    epoch_store: EpochStore,
    revocation_store: RevocationStore,
    *,
    restore_marker: str | None = None,
    expected_epoch: int | None = None,
    initialize_if_missing: bool = False,
    now: datetime | None = None,
    also_revoke: Callable[[], None] | None = None,
    replay_store: ReplayStore | None = None,
) -> EpochReady:
    """Mandatory boot/serve hook before mounting/serving MCP routes or AS.

    Fails closed (``StoreUnavailable``/``EpochNotReady``) if the stores are
    unavailable or uninitialized.  When ``initialize_if_missing`` is set a
    fresh store is initialized to epoch 1.  A restore-marker or expected-epoch
    mismatch increments the epoch and revokes all older artifacts before
    returning, so restored backups cannot keep old devices/refresh/replay
    entries alive.
    """
    moment = utc_now(now)
    try:
        if not epoch_store.is_initialized():
            if not initialize_if_missing:
                raise EpochNotReady("epoch store uninitialized")
            epoch = epoch_store.initialize(now=moment)
            epoch_store.set_restore_marker(restore_marker or f"boot:{epoch}")
            revocation_store.revoke_all("initialized", before_epoch=epoch)
            if also_revoke is not None:
                also_revoke()
            _probe_ready_stores(revocation_store, replay_store, epoch=epoch)
            return EpochReady(epoch=epoch, initialized=True)
        epoch = epoch_store.current_epoch()
    except StoreUnavailable:
        raise
    except EpochNotReady:
        raise
    except Exception as error:
        raise StoreUnavailable(f"epoch store unavailable: {error}") from error
    bumped = False
    if expected_epoch is not None and epoch != expected_epoch:
        epoch = epoch_store.bump_epoch("epoch_mismatch", now=moment)
        revocation_store.revoke_all("epoch_mismatch", before_epoch=epoch)
        bumped = True
    if restore_marker is not None and epoch_store.restore_marker() != restore_marker:
        epoch = epoch_store.bump_epoch("restore_marker_mismatch", now=moment)
        revocation_store.revoke_all("restore_mismatch", before_epoch=epoch)
        epoch_store.set_restore_marker(restore_marker)
        bumped = True
    if bumped and also_revoke is not None:
        also_revoke()
    _probe_ready_stores(revocation_store, replay_store, epoch=epoch)
    return EpochReady(epoch=epoch, bumped=bumped)


def initialize_epoch_store(
    epoch_store: EpochStore,
    revocation_store: RevocationStore,
    *,
    restore_marker: str = "boot:1",
    now: datetime | None = None,
    replay_store: ReplayStore | None = None,
) -> EpochReady:
    """Explicit fresh-install initialization (product-owned boot step)."""
    moment = utc_now(now)
    epoch = epoch_store.initialize(now=moment)
    if epoch_store.restore_marker() is None:
        epoch_store.set_restore_marker(restore_marker)
    revocation_store.revoke_all("initialized", before_epoch=epoch)
    _probe_ready_stores(revocation_store, replay_store, epoch=epoch)
    return EpochReady(epoch=epoch, initialized=True)


def purge_expired_replay(
    replay_store: ReplayStore,
    *,
    now: datetime | None = None,
) -> int:
    """Convenience purge wrapper if a store exposes it (tests/ops)."""
    moment = utc_now(now)
    return int(replay_store.purge_expired(now=moment))


def new_refresh_family(
    *,
    user_id: str,
    client_id: str,
    binding_id: str,
    scope: tuple[str, ...],
    resource: str,
    issuer: str,
    token: str,
    epoch: int,
    now: datetime,
    rolling_days: int = 30,
    absolute_days: int = 30,
    dpop_jkt: str | None = None,
) -> RefreshFamilyRecord:
    if absolute_days > 30 or rolling_days > absolute_days:
        raise ValueError("refresh family caps must satisfy rolling <= absolute <= 30 days")
    token_hash = hash_secret(token)
    return RefreshFamilyRecord(
        family_id=f"fam-{hashlib.sha256(token.encode()).hexdigest()[:24]}",
        user_id=user_id,
        client_id=client_id,
        binding_id=binding_id,
        scope=scope,
        resource=resource,
        issuer=issuer,
        created_at=now,
        absolute_expires_at=now + timedelta(days=absolute_days),
        expires_at=now + timedelta(days=rolling_days),
        current_token_hash=token_hash,
        token_hashes=(token_hash,),
        epoch=epoch,
        dpop_jkt=dpop_jkt,
    )


def validate_epoch_consistency(
    epoch_store: EpochStore,
    revocation_store: RevocationStore,
    *,
    epoch: int,
) -> bool:
    """Return False when an artifact's epoch is revoked/missing."""
    try:
        if not epoch_store.is_initialized():
            return False
        if epoch_store.current_epoch() != epoch:
            return False
        return not revocation_store.is_epoch_revoked(epoch)
    except StoreUnavailable:
        raise


__all__ = [
    "AllowlistedClientRegistry",
    "AuthCodeRecord",
    "AuthCodeStore",
    "CimdResolver",
    "DeviceCodeRecord",
    "DeviceCodeStore",
    "DevicePollResult",
    "EpochReady",
    "EpochStore",
    "InMemoryAuthCodeStore",
    "InMemoryDeviceCodeStore",
    "InMemoryEpochStore",
    "InMemoryOAuthStores",
    "InMemoryRefreshFamilyStore",
    "InMemoryReplayStore",
    "InMemoryRevocationStore",
    "OAuthClientGrantStore",
    "OAuthClientRecord",
    "RefreshFamilyRecord",
    "RefreshFamilyStore",
    "ReplayStore",
    "RevocationStore",
    "RotateResult",
    "SqliteAuthCodeStore",
    "SqliteDeviceCodeStore",
    "SqliteEpochStore",
    "SqliteOAuthStores",
    "SqliteRefreshFamilyStore",
    "SqliteReplayStore",
    "SqliteRevocationStore",
    "ensure_epoch_ready",
    "hash_secret",
    "initialize_epoch_store",
    "new_refresh_family",
    "purge_expired_replay",
    "utc_now",
    "validate_epoch_consistency",
]
