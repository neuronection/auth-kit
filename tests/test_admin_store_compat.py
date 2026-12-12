"""Plan 88b compatibility: a custom store/sink can adopt the transactional
admin contract without the kit returning 500.

This is the documented escape hatch for products whose store is not the
reference `SqlUserStore`: implement `apply_user_mutation` on the store and
`record_in_session` on the sink (one transaction, no separate commit).
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from fastapi.testclient import TestClient

from nx_auth.audit import AuditEvent
from nx_auth.protocols import EmailAlreadyExists, LastAdminError, UserRecord
from nx_auth.testing import csrf_headers, make_test_app

ADMIN_EMAIL = "admin@example.com"
OTHER_EMAIL = "other@example.com"
PASSWORD = "correct-horse-battery"


class _MemoryTx:
    def __init__(self, sink: MemoryAuditSink) -> None:
        self._sink = sink
        self.events: list[AuditEvent] = []

    def commit(self) -> None:
        self._sink.events.extend(self.events)


class MemoryAuditSink:
    """A representative product sink with an in-transaction write."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)

    def record_in_session(self, session: _MemoryTx, event: AuditEvent) -> None:
        session.events.append(event)


class MemoryUserStore:
    """A representative product store implementing the admin contract."""

    def __init__(self) -> None:
        self._users: dict[str, UserRecord] = {}

    # -- UserStore ---------------------------------------------------------

    def get(self, user_id: str) -> UserRecord | None:
        return self._users.get(user_id)

    def get_by_email(self, email: str) -> UserRecord | None:
        normalized = email.lower()
        return next(
            (user for user in self._users.values() if user.email == normalized), None
        )

    def count(self) -> int:
        return len(self._users)

    def create(
        self,
        *,
        email: str,
        password_hash: str | None,
        full_name: str = "",
        is_admin: bool | None = None,
        user_id: str | None = None,
    ) -> UserRecord:
        normalized = email.lower().strip()
        if self.get_by_email(normalized) is not None:
            raise EmailAlreadyExists(normalized)
        effective_admin = len(self._users) == 0 if is_admin is None else is_admin
        user = UserRecord(
            id=user_id or str(uuid.uuid4()),
            email=normalized,
            password_hash=password_hash,
            full_name=full_name,
            is_active=True,
            is_admin=effective_admin,
            failed_login_attempts=0,
            locked_until=None,
            token_version=1,
            created_at=datetime.now(UTC),
        )
        self._users[user.id] = user
        return user

    def set_login_failures(
        self, user_id: str, failed: int, locked_until: datetime | None
    ) -> None:
        self._replace(
            user_id, failed_login_attempts=failed, locked_until=locked_until
        )

    def reset_login_failures(self, user_id: str) -> None:
        self.set_login_failures(user_id, 0, None)

    def bump_token_version(self, user_id: str) -> int:
        user = self._users.get(user_id)
        if user is None:
            return 0
        updated = user.token_version + 1
        self._users[user_id] = replace(user, token_version=updated)
        return updated

    def set_password(self, user_id: str, password_hash: str) -> None:
        self._replace(user_id, password_hash=password_hash)

    def list(self) -> list[UserRecord]:
        return sorted(
            self._users.values(),
            key=lambda user: (
                user.created_at or datetime.min.replace(tzinfo=UTC),
                user.id,
            ),
        )

    def set_active(self, user_id: str, is_active: bool) -> None:
        self._replace(user_id, is_active=is_active)

    def set_admin(self, user_id: str, is_admin: bool) -> None:
        self._replace(user_id, is_admin=is_admin)

    def count_admins(self) -> int:
        return sum(1 for user in self._users.values() if user.is_admin)

    def delete(self, user_id: str) -> None:
        self._users.pop(user_id, None)

    def activity_counts(self) -> dict[str, int]:
        return {}

    # -- TransactionalUserStore --------------------------------------------

    def apply_user_mutation(
        self,
        user_id: str,
        *,
        is_active: bool | None = None,
        is_admin: bool | None = None,
        password_hash: str | None = None,
        clear_lockout: bool = False,
        bump_token_version: bool = False,
        guard_last_admin: bool = False,
        audit: MemoryAuditSink | None = None,
        audit_event: AuditEvent | None = None,
    ) -> UserRecord | None:
        staged = dict(self._users)
        user = staged.get(user_id)
        if user is None:
            return None
        was_active_admin = user.is_admin and user.is_active

        changes: dict[str, Any] = {}
        changed = False
        if is_active is not None and is_active != user.is_active:
            changes["is_active"] = is_active
            changed = True
        if is_admin is not None and is_admin != user.is_admin:
            changes["is_admin"] = is_admin
            changed = True
        if password_hash is not None:
            changes["password_hash"] = password_hash
            changed = True
        if clear_lockout:
            changes["failed_login_attempts"] = 0
            changes["locked_until"] = None
        if bump_token_version or changed:
            changes["token_version"] = user.token_version + 1
        updated = replace(user, **changes)
        staged[user_id] = updated

        if guard_last_admin and was_active_admin:
            active_admins = sum(
                1
                for candidate in staged.values()
                if candidate.is_admin and candidate.is_active
            )
            if active_admins == 0:
                raise LastAdminError("Cannot remove the last active admin")

        tx = _MemoryTx(audit) if audit is not None else None
        if audit is not None and tx is not None:
            if audit_event is None:
                raise ValueError("audit_event is required when audit is provided")
            audit.record_in_session(tx, audit_event)
        self._users = staged
        if tx is not None:
            tx.commit()
        return updated

    def _replace(self, user_id: str, **changes: Any) -> None:
        user = self._users.get(user_id)
        if user is not None:
            self._users[user_id] = replace(user, **changes)


def test_custom_store_and_sink_adopt_the_transactional_contract() -> None:
    app = make_test_app()
    store = MemoryUserStore()
    sink = MemoryAuditSink()
    app.state.auth.users = store
    app.state.auth.audit = sink

    with TestClient(app) as client:
        register = client.post(
            "/api/v1/auth/register",
            json={"email": ADMIN_EMAIL, "password": PASSWORD},
        )
        assert register.status_code == 201
        with TestClient(app) as other:
            plain = other.post(
                "/api/v1/auth/register",
                json={"email": OTHER_EMAIL, "password": PASSWORD},
            )
            assert plain.status_code == 201
            changed = client.patch(
                f"/api/v1/admin/users/{plain.json()['id']}",
                json={"is_admin": True},
                headers=csrf_headers(client),
            )
            assert changed.status_code == 200

    promoted = store.get_by_email(OTHER_EMAIL)
    assert promoted is not None and promoted.is_admin is True
    rows = [event for event in sink.events if event.action == "admin.user_update"]
    assert len(rows) == 1
    assert rows[0].details == {"is_admin": "true"}
