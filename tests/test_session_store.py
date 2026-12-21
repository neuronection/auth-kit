"""`SqlSessionStore` semantics beyond the endpoint flows: the
compare-and-swap rotation capability (`AtomicRotateStore`,
identity-auth §8) that closes the concurrent-refresh race — the router
refresh path uses it whenever the store implements it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, insert
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from nx_auth.sqlalchemy_stores import AuthSessionRow, SqlSessionStore, create_all


def _store() -> SqlSessionStore:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    create_all(engine)
    return SqlSessionStore(sessionmaker(engine))


def _new_family(store: SqlSessionStore, **extra: str) -> str:
    now = datetime.now(UTC)
    return store.create(
        user_id=str(uuid4()),
        refresh_jti_hash="expected-hash",
        expires_at=now + timedelta(minutes=5),
        absolute_expires_at=now + timedelta(days=7),
        **extra,
    )


def test_rotate_if_current_rotates_when_hash_matches() -> None:
    store = _store()
    family = _new_family(store)
    later = datetime.now(UTC) + timedelta(minutes=10)
    assert store.rotate_if_current(
        family,
        expected_refresh_jti_hash="expected-hash",
        new_refresh_jti_hash="rotated-hash",
        expires_at=later,
    )
    row = store.get(family)
    assert row is not None
    assert row.refresh_jti_hash == "rotated-hash"
    assert row.expires_at == later
    assert row.revoked_at is None


def test_rotate_if_current_stale_hash_loses_and_leaves_row_unchanged() -> None:
    store = _store()
    family = _new_family(store)
    original = store.get(family)
    assert original is not None
    assert not store.rotate_if_current(
        family,
        expected_refresh_jti_hash="superseded-hash",
        new_refresh_jti_hash="raced-hash",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    row = store.get(family)
    assert row is not None
    assert row.refresh_jti_hash == original.refresh_jti_hash
    assert row.expires_at == original.expires_at


def test_rotate_if_current_refuses_revoked_family() -> None:
    store = _store()
    family = _new_family(store)
    store.revoke(family)
    assert not store.rotate_if_current(
        family,
        expected_refresh_jti_hash="expected-hash",
        new_refresh_jti_hash="rotated-hash",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    row = store.get(family)
    assert row is not None
    assert row.revoked_at is not None
    assert row.refresh_jti_hash == "expected-hash"


def test_rotate_if_current_unknown_family_returns_false() -> None:
    store = _store()
    assert not store.rotate_if_current(
        str(uuid4()),
        expected_refresh_jti_hash="expected-hash",
        new_refresh_jti_hash="rotated-hash",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )


# ---------------------------------------------------------------------------
# device facts (ip / user_agent / last_seen_at)
# ---------------------------------------------------------------------------


def test_create_persists_device_facts_and_seeds_last_seen() -> None:
    store = _store()
    family = _new_family(
        store, client_label="laptop", ip="203.0.113.7", user_agent="StudyDesk/2.1"
    )
    row = store.get(family)
    assert row is not None
    assert row.client_label == "laptop"
    assert row.ip == "203.0.113.7"
    assert row.user_agent == "StudyDesk/2.1"
    assert row.last_seen_at is not None


def test_touch_writes_at_most_once_per_interval() -> None:
    store = _store()
    family = _new_family(store)
    initial = store.get(family)
    assert initial is not None and initial.last_seen_at is not None

    # Inside the 5-minute window: the conditional UPDATE writes nothing.
    store.touch(family, last_seen_at=initial.last_seen_at + timedelta(seconds=60))
    unchanged = store.get(family)
    assert unchanged is not None
    assert unchanged.last_seen_at == initial.last_seen_at

    # Past the window: the stamp moves forward.
    later = initial.last_seen_at + timedelta(seconds=301)
    store.touch(family, last_seen_at=later)
    touched = store.get(family)
    assert touched is not None
    assert touched.last_seen_at == later


def test_touch_never_stamps_a_revoked_family() -> None:
    store = _store()
    family = _new_family(store)
    before = store.get(family)
    assert before is not None and before.last_seen_at is not None
    store.revoke(family)
    store.touch(family, last_seen_at=before.last_seen_at + timedelta(hours=1))
    after = store.get(family)
    assert after is not None
    assert after.last_seen_at == before.last_seen_at


def test_revoke_clears_ip_and_user_agent_but_keeps_times() -> None:
    store = _store()
    family = _new_family(store, ip="198.51.100.9", user_agent="OldBrowser/1.0")
    store.revoke(family)
    row = store.get(family)
    assert row is not None
    assert row.revoked_at is not None
    assert row.ip is None
    assert row.user_agent is None
    assert row.last_seen_at is not None


@pytest.mark.parametrize("expired_column", ["expires_at", "absolute_expires_at"])
def test_list_for_user_lazily_clears_expired_unrevoked_device_facts(
    expired_column: str,
) -> None:
    store = _store()
    user_id = str(uuid4())
    now = datetime.now(UTC)
    past = now - timedelta(minutes=1)
    future = now + timedelta(days=7)
    family = store.create(
        user_id=user_id,
        refresh_jti_hash="expired-hash",
        expires_at=past if expired_column == "expires_at" else future,
        absolute_expires_at=past if expired_column == "absolute_expires_at" else future,
        client_label="laptop",
        ip="203.0.113.7",
        user_agent="StudyDesk/2.1",
    )
    before = store.get(family)
    assert before is not None
    assert before.last_seen_at is not None

    listed = store.list_for_user(user_id)
    assert len(listed) == 1
    assert listed[0].id == family
    assert listed[0].ip is None
    assert listed[0].user_agent is None
    assert listed[0].last_seen_at is None
    # the lazy clear is persisted, not only masked in the returned record
    persisted = store.get(family)
    assert persisted is not None
    assert persisted.ip is None
    assert persisted.user_agent is None
    assert persisted.last_seen_at is None


def test_list_for_user_leaves_active_family_device_facts_intact() -> None:
    store = _store()
    user_id = str(uuid4())
    now = datetime.now(UTC)
    family = store.create(
        user_id=user_id,
        refresh_jti_hash="active-hash",
        expires_at=now + timedelta(minutes=5),
        absolute_expires_at=now + timedelta(days=7),
        client_label="laptop",
        ip="198.51.100.9",
        user_agent="OldBrowser/1.0",
    )
    before = store.get(family)
    assert before is not None and before.last_seen_at is not None

    listed = store.list_for_user(user_id)
    assert len(listed) == 1
    assert listed[0].ip == "198.51.100.9"
    assert listed[0].user_agent == "OldBrowser/1.0"
    assert listed[0].last_seen_at == before.last_seen_at
    persisted = store.get(family)
    assert persisted is not None
    assert persisted.ip == "198.51.100.9"
    assert persisted.user_agent == "OldBrowser/1.0"
    assert persisted.last_seen_at == before.last_seen_at


def test_list_for_user_keeps_revoked_last_seen_even_when_time_expired() -> None:
    store = _store()
    user_id = str(uuid4())
    now = datetime.now(UTC)
    family = store.create(
        user_id=user_id,
        refresh_jti_hash="revoked-hash",
        expires_at=now - timedelta(minutes=1),
        absolute_expires_at=now - timedelta(minutes=1),
        client_label="laptop",
        ip="198.51.100.9",
        user_agent="OldBrowser/1.0",
    )
    before = store.get(family)
    assert before is not None and before.last_seen_at is not None
    store.revoke(family)

    listed = store.list_for_user(user_id)
    assert len(listed) == 1
    assert listed[0].revoked_at is not None
    assert listed[0].ip is None
    assert listed[0].user_agent is None
    assert listed[0].last_seen_at == before.last_seen_at
    persisted = store.get(family)
    assert persisted is not None
    assert persisted.ip is None
    assert persisted.user_agent is None
    assert persisted.last_seen_at == before.last_seen_at


def test_pre_migration_row_reads_null_device_facts() -> None:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    create_all(engine)
    family = str(uuid4())
    now = datetime.now(UTC)
    with engine.begin() as connection:
        connection.execute(
            insert(AuthSessionRow).values(
                id=family,
                user_id=str(uuid4()),
                refresh_jti_hash="old-hash",
                expires_at=now,
                absolute_expires_at=now + timedelta(days=7),
                client_label="old",
                created_at=now,
            )
        )
    row = SqlSessionStore(sessionmaker(engine)).get(family)
    assert row is not None
    assert row.ip is None
    assert row.user_agent is None
    assert row.last_seen_at is None
