"""Store protocols, atomicity, fail-closed outage, epoch/restore protocols."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from nx_auth.mcp_oauth import (
    STUDY_SCOPES,
    AllowlistedClientRegistry,
    AuthCodeRecord,
    AuthCodeStore,
    DeviceCodeRecord,
    DeviceCodeStore,
    EpochNotReady,
    EpochStore,
    InMemoryOAuthStores,
    McpSigningKeys,
    OAuthClientGrantStore,
    OAuthClientRecord,
    OAuthProtocolError,
    OAuthService,
    RefreshFamilyRecord,
    RefreshFamilyStore,
    ReplayStore,
    RevocationStore,
    SqliteAuthCodeStore,
    SqliteOAuthStores,
    SqliteRefreshFamilyStore,
    SqliteReplayStore,
    StoreUnavailable,
    ensure_epoch_ready,
    hash_secret,
    initialize_epoch_store,
    mount_mcp_oauth,
    new_refresh_family,
    new_refresh_token,
)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
ISSUER = "https://app.example.com"


def _service(
    stores: InMemoryOAuthStores | SqliteOAuthStores,
    *,
    keys: McpSigningKeys | None = None,
) -> OAuthService:
    keys = keys or McpSigningKeys.generate(kid="k1", now=NOW)
    return OAuthService(
        issuer=ISSUER,
        clients=stores.clients,
        auth_codes=stores.auth_codes,
        device_codes=stores.device_codes,
        refresh_families=stores.refresh_families,
        replay=stores.replay,
        epochs=stores.epochs,
        revocations=stores.revocations,
        keys=keys,
        allowed_scopes=STUDY_SCOPES,
        clock=lambda: NOW,
    )


def _register_client(stores: InMemoryOAuthStores | SqliteOAuthStores) -> None:
    stores.clients.register(
        OAuthClientRecord(
            client_id="native-1",
            name="Native",
            redirect_uris=("http://127.0.0.1:43210/cb",),
            scopes=STUDY_SCOPES,
        )
    )


def _auth_code_record(code: str, *, now: datetime = NOW) -> AuthCodeRecord:
    return AuthCodeRecord(
        code_hash=hash_secret(code),
        client_id="native-1",
        redirect_uri="http://127.0.0.1:43210/cb",
        user_id="user-1",
        scope=("study.read",),
        resource=f"{ISSUER}/api/v1/mcp-server",
        code_challenge="A" * 43,
        code_challenge_method="S256",
        issuer=ISSUER,
        binding_id="binding-1",
        expires_at=now + timedelta(seconds=300),
        created_at=now,
    )


def _device_record(device_code: str, user_code: str, *, now: datetime = NOW) -> DeviceCodeRecord:
    return DeviceCodeRecord(
        device_code_hash=hash_secret(device_code),
        user_code_hash=hash_secret(user_code),
        client_id="native-1",
        scope=("study.read",),
        resource=f"{ISSUER}/api/v1/mcp-server",
        issuer=ISSUER,
        expires_at=now + timedelta(seconds=600),
        interval_seconds=5,
        created_at=now,
    )


def _refresh_record(
    token: str,
    *,
    now: datetime = NOW,
    epoch: int = 1,
    dpop_jkt: str | None = None,
) -> RefreshFamilyRecord:
    return new_refresh_family(
        user_id="user-1",
        client_id="native-1",
        binding_id="binding-1",
        scope=("study.read",),
        resource=f"{ISSUER}/api/v1/mcp-server",
        issuer=ISSUER,
        token=token,
        epoch=epoch,
        now=now,
        dpop_jkt=dpop_jkt,
    )


def test_reference_stores_satisfy_protocols() -> None:
    memory = InMemoryOAuthStores()
    assert isinstance(memory.clients, OAuthClientGrantStore)
    assert isinstance(AllowlistedClientRegistry(), OAuthClientGrantStore)
    assert isinstance(memory.auth_codes, AuthCodeStore)
    assert isinstance(memory.device_codes, DeviceCodeStore)
    assert isinstance(memory.refresh_families, RefreshFamilyStore)
    assert isinstance(memory.replay, ReplayStore)
    assert isinstance(memory.epochs, EpochStore)
    assert isinstance(memory.revocations, RevocationStore)


def test_inmemory_outage_fails_closed() -> None:
    stores = InMemoryOAuthStores()
    stores.set_available(False)
    with pytest.raises(StoreUnavailable):
        stores.auth_codes.issue(_auth_code_record("code"))
    with pytest.raises(StoreUnavailable):
        stores.device_codes.create(_device_record("d", "U"))
    with pytest.raises(StoreUnavailable):
        stores.refresh_families.create(_refresh_record("r"))
    with pytest.raises(StoreUnavailable):
        stores.replay.claim("b", "j", expires_at=NOW, now=NOW)
    with pytest.raises(StoreUnavailable):
        stores.epochs.is_initialized()
    with pytest.raises(StoreUnavailable):
        stores.revocations.is_revoked("binding", "b")


def test_token_endpoint_store_outage_returns_503_no_store() -> None:
    stores = InMemoryOAuthStores()
    stores.epochs.initialize(now=NOW)
    _register_client(stores)
    service = _service(stores)
    app = FastAPI()
    assert mount_mcp_oauth(app, service=service, remote_enabled=True) is True
    stores.set_available(False)
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": "opaque-refresh-token",
                "client_id": "native-1",
            },
        )
    assert response.status_code == 503
    assert response.json()["error"] == "temporarily_unavailable"
    assert response.headers["cache-control"] == "no-store"
    assert "opaque-refresh-token" not in response.text


def test_auth_code_expiry_and_atomic_single_use(tmp_path: Path) -> None:
    memory = InMemoryOAuthStores()
    record = _auth_code_record("code-1")
    memory.auth_codes.issue(record)
    assert memory.auth_codes.consume(record.code_hash, now=NOW) is not None
    assert memory.auth_codes.consume(record.code_hash, now=NOW) is None
    expired = _auth_code_record("code-2")
    memory.auth_codes.issue(expired)
    assert memory.auth_codes.consume(expired.code_hash, now=NOW + timedelta(seconds=301)) is None

    path = tmp_path / "oauth.db"
    store = SqliteAuthCodeStore(path)
    store.issue(_auth_code_record("code-3"))
    record3 = _auth_code_record("code-3")
    store.issue(_auth_code_record("code-4"))
    assert store.consume(record3.code_hash, now=NOW) is not None
    assert store.consume(record3.code_hash, now=NOW) is None
    store.close()


def test_two_worker_auth_code_consume_only_one_wins(tmp_path: Path) -> None:
    path = tmp_path / "oauth.db"
    setup = SqliteAuthCodeStore(path)
    record = _auth_code_record("code-race")
    setup.issue(record)
    setup.close()
    barrier = threading.Barrier(2)

    def worker() -> bool:
        store = SqliteAuthCodeStore(path)
        try:
            barrier.wait(timeout=5)
            return store.consume(record.code_hash, now=NOW) is not None
        finally:
            store.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: worker(), range(2)))
    assert sorted(results) == [False, True]


def test_device_poll_slow_down_expiry_and_single_consume() -> None:
    memory = InMemoryOAuthStores()
    record = _device_record("device-1", "USER-CODE")
    memory.device_codes.create(record)
    assert memory.device_codes.poll(record.device_code_hash, now=NOW).status == "pending"
    slow = memory.device_codes.poll(record.device_code_hash, now=NOW + timedelta(seconds=1))
    assert slow.status == "slow_down"
    assert slow.interval_seconds == 10
    decided = memory.device_codes.decide(
        record.user_code_hash,
        status="approved",
        user_id="user-1",
        binding_id="binding-1",
        now=NOW,
    )
    assert decided is not None
    first = memory.device_codes.poll(record.device_code_hash, now=NOW + timedelta(seconds=20))
    assert first.status == "approved"
    second = memory.device_codes.poll(record.device_code_hash, now=NOW + timedelta(seconds=40))
    assert second.status == "consumed"
    expired = _device_record("device-2", "OTHER-CODE")
    memory.device_codes.create(expired)
    assert (
        memory.device_codes.poll(expired.device_code_hash, now=NOW + timedelta(seconds=601)).status
        == "expired"
    )
    assert (
        memory.device_codes.decide(
            expired.user_code_hash,
            status="approved",
            user_id="user-1",
            binding_id="b",
            now=NOW + timedelta(seconds=601),
        )
        is None
    )


def test_sqlite_reference_stores_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "oauth.db"
    stores = SqliteOAuthStores(path)
    stores.epochs.initialize(now=NOW)
    assert stores.epochs.current_epoch() == 1
    stores.epochs.set_restore_marker("marker-A")
    assert stores.epochs.restore_marker() == "marker-A"

    record = _auth_code_record("sqlite-code")
    stores.auth_codes.issue(record)
    assert stores.auth_codes.get(record.code_hash) == record
    assert stores.auth_codes.consume(record.code_hash, now=NOW) is not None

    device = _device_record("sqlite-device", "SQLITE-CODE")
    stores.device_codes.create(device)
    assert stores.device_codes.get_by_device_code(device.device_code_hash) == device
    assert (
        stores.device_codes.decide(
            device.user_code_hash,
            status="denied",
            user_id="user-1",
            binding_id="",
            now=NOW,
        )
        is not None
    )
    assert stores.device_codes.poll(device.device_code_hash, now=NOW).status == "denied"

    token = new_refresh_token()
    family = _refresh_record(token, dpop_jkt="thumbprint-1")
    stores.refresh_families.create(family)
    assert stores.refresh_families.get_by_token_hash(family.current_token_hash) == family
    stored_family = stores.refresh_families.get(family.family_id)
    assert stored_family is not None and stored_family.dpop_jkt == "thumbprint-1"
    new_hash = hash_secret("new-token")
    rotated = stores.refresh_families.rotate_if_current(
        family.family_id,
        expected_token_hash=family.current_token_hash,
        new_token_hash=new_hash,
        expires_at=NOW + timedelta(days=7),
        now=NOW,
    )
    assert rotated.outcome == "rotated"
    reuse = stores.refresh_families.rotate_if_current(
        family.family_id,
        expected_token_hash=family.current_token_hash,
        new_token_hash=hash_secret("third"),
        expires_at=NOW + timedelta(days=7),
        now=NOW,
    )
    assert reuse.outcome == "reuse"
    assert len(stores.refresh_families.list_for_user("user-1")) == 1
    assert stores.refresh_families.revoke(family.family_id, reason="test", now=NOW) is True

    assert stores.replay.claim(
        "binding-1", "jti-1", expires_at=NOW + timedelta(seconds=300), now=NOW
    )
    assert not stores.replay.claim(
        "binding-1", "jti-1", expires_at=NOW + timedelta(seconds=300), now=NOW
    )
    assert stores.replay.is_claimed("binding-1", "jti-1")
    assert stores.replay.purge_expired(now=NOW + timedelta(seconds=301)) == 1

    stores.revocations.revoke("binding", "binding-1")
    assert stores.revocations.is_revoked("binding", "binding-1")
    stores.revocations.revoke_epoch(5)
    assert stores.revocations.is_epoch_revoked(5)
    stores.revocations.revoke_all("restore", before_epoch=7)
    assert stores.revocations.is_revoked("refresh_family", "fam", epoch=6)
    assert not stores.revocations.is_revoked("refresh_family", "fam", epoch=7)
    stores.close()

    reopened = SqliteOAuthStores(path)
    assert reopened.epochs.current_epoch() == 1
    assert reopened.revocations.is_epoch_revoked(5)
    reopened.close()


def test_two_worker_replay_claim_and_refresh_cas(tmp_path: Path) -> None:
    path = tmp_path / "oauth.db"
    setup = SqliteOAuthStores(path)
    setup.epochs.initialize(now=NOW)
    token = new_refresh_token()
    family = _refresh_record(token)
    setup.refresh_families.create(family)
    setup.close()

    barrier = threading.Barrier(2)

    def claim_worker() -> bool:
        store = SqliteReplayStore(path)
        try:
            barrier.wait(timeout=5)
            return store.claim(
                "binding-1",
                "jti-race",
                expires_at=NOW + timedelta(seconds=300),
                now=NOW,
            )
        finally:
            store.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = list(pool.map(lambda _: claim_worker(), range(2)))
    assert sorted(claims) == [False, True]

    rotate_barrier = threading.Barrier(2)

    def rotate_worker(index: int) -> str:
        store = SqliteRefreshFamilyStore(path)
        try:
            rotate_barrier.wait(timeout=5)
            result = store.rotate_if_current(
                family.family_id,
                expected_token_hash=family.current_token_hash,
                new_token_hash=hash_secret(f"winner-{index}"),
                expires_at=NOW + timedelta(days=7),
                now=NOW,
            )
            return result.outcome
        finally:
            store.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(rotate_worker, (0, 1)))
    assert sorted(outcomes) == ["reuse", "rotated"]


def test_replay_unique_binding_and_expiry_reclaim(tmp_path: Path) -> None:
    store = SqliteOAuthStores(tmp_path / "replay.db")
    store.replay.claim("binding-a", "same-jti", expires_at=NOW + timedelta(seconds=300), now=NOW)
    assert store.replay.claim(
        "binding-b", "same-jti", expires_at=NOW + timedelta(seconds=300), now=NOW
    )
    assert not store.replay.claim(
        "binding-a", "same-jti", expires_at=NOW + timedelta(seconds=300), now=NOW
    )
    assert store.replay.claim(
        "binding-a",
        "same-jti",
        expires_at=NOW + timedelta(seconds=600),
        now=NOW + timedelta(seconds=301),
    )
    store.close()


def test_ensure_epoch_ready_fail_closed_and_initialize() -> None:
    epochs = InMemoryOAuthStores().epochs
    revocations = InMemoryOAuthStores().revocations
    with pytest.raises(EpochNotReady):
        ensure_epoch_ready(epochs, revocations, now=NOW)
    calls: list[str] = []
    ready = ensure_epoch_ready(
        epochs,
        revocations,
        initialize_if_missing=True,
        restore_marker="boot:1",
        also_revoke=lambda: calls.append("revoke"),
        now=NOW,
    )
    assert ready.initialized is True
    assert ready.epoch == 1
    assert calls == ["revoke"]
    assert epochs.restore_marker() == "boot:1"

    epochs.available = False
    with pytest.raises(StoreUnavailable):
        ensure_epoch_ready(epochs, revocations, now=NOW)


def test_restore_marker_mismatch_bumps_epoch_and_rejects_old_artifacts(
    tmp_path: Path,
) -> None:
    stores = InMemoryOAuthStores()
    _register_client(stores)
    initialize_epoch_store(stores.epochs, stores.revocations, restore_marker="backup-A", now=NOW)
    service = _service(stores)
    device = service.start_device_authorization(client_id="native-1", scope="study.read")
    service.decide_device_consent(
        device.user_code, user_id="user-1", approve=True, binding_id="binding-1"
    )
    pair = service.poll_device_token(device_code=device.device_code, client_id="native-1")
    old_refresh = pair.refresh_token

    ready = ensure_epoch_ready(
        stores.epochs,
        stores.revocations,
        restore_marker="backup-B",
        now=NOW,
    )
    assert ready.bumped is True
    assert ready.epoch == 2
    assert stores.revocations.is_epoch_revoked(1)
    with pytest.raises(OAuthProtocolError):
        service.refresh(refresh_token=old_refresh, client_id="native-1")

    old_device = service.start_device_authorization(client_id="native-1", scope="study.read")
    ensure_epoch_ready(stores.epochs, stores.revocations, restore_marker="backup-C", now=NOW)
    with pytest.raises(OAuthProtocolError):
        service.poll_device_token(device_code=old_device.device_code, client_id="native-1")

    sqlite_stores = SqliteOAuthStores(tmp_path / "oauth.db")
    _register_client(sqlite_stores)
    initialize_epoch_store(
        sqlite_stores.epochs, sqlite_stores.revocations, restore_marker="a", now=NOW
    )
    sqlite_ready = ensure_epoch_ready(
        sqlite_stores.epochs,
        sqlite_stores.revocations,
        restore_marker="b",
        now=NOW,
    )
    assert sqlite_ready.bumped is True
    assert sqlite_ready.epoch == 2
    sqlite_stores.close()


def test_client_registry_requires_scopes_and_cimd_id_match() -> None:
    with pytest.raises(ValueError):
        AllowlistedClientRegistry(
            [OAuthClientRecord(client_id="empty", name="Empty", redirect_uris=(), scopes=())]
        )
    with pytest.raises(ValueError):
        AllowlistedClientRegistry(
            [
                OAuthClientRecord(
                    client_id="wild", name="Wild", redirect_uris=(), scopes=("study.*",)
                )
            ]
        )

    class _Resolver:
        def __init__(self, record: OAuthClientRecord) -> None:
            self.record = record

        def resolve(self, client_id: str) -> OAuthClientRecord | None:
            del client_id
            return self.record

    requested = "https://client.example/app"
    mismatched = OAuthClientRecord(
        client_id="https://other.example/app",
        name="Other",
        redirect_uris=("http://127.0.0.1:43210/cb",),
        scopes=("study.read",),
    )
    registry = AllowlistedClientRegistry(
        cimd_resolver=_Resolver(mismatched),
        cimd_allowed_hosts=("client.example",),
    )
    assert registry.get_client(requested) is None
    matching = OAuthClientRecord(
        client_id=requested,
        name="Matching",
        redirect_uris=("http://127.0.0.1:43210/cb",),
        scopes=("study.read",),
    )
    registry_match = AllowlistedClientRegistry(
        cimd_resolver=_Resolver(matching),
        cimd_allowed_hosts=("client.example",),
    )
    assert registry_match.get_client(requested) == matching


def test_ensure_epoch_ready_probes_revocation_and_replay_stores() -> None:
    stores = InMemoryOAuthStores()
    stores.epochs.initialize(now=NOW)
    stores.revocations.available = False
    with pytest.raises(StoreUnavailable):
        ensure_epoch_ready(stores.epochs, stores.revocations, now=NOW)
    stores.revocations.available = True
    stores.replay.available = False
    with pytest.raises(StoreUnavailable):
        ensure_epoch_ready(
            stores.epochs,
            stores.revocations,
            replay_store=stores.replay,
            now=NOW,
        )
    stores.replay.available = True
    ready = ensure_epoch_ready(
        stores.epochs, stores.revocations, replay_store=stores.replay, now=NOW
    )
    assert ready.epoch == 1

    fresh = InMemoryOAuthStores()
    fresh.revocations.available = False
    with pytest.raises(StoreUnavailable):
        ensure_epoch_ready(
            fresh.epochs,
            fresh.revocations,
            initialize_if_missing=True,
            now=NOW,
        )


def test_epoch_mismatch_and_revocation_checks(tmp_path: Path) -> None:
    stores = SqliteOAuthStores(tmp_path / "epochs.db")
    stores.epochs.initialize(now=NOW)
    ready = ensure_epoch_ready(stores.epochs, stores.revocations, expected_epoch=99, now=NOW)
    assert ready.bumped is True
    assert ready.epoch == 2
    stores.close()
