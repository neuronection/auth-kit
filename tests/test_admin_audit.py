"""Plan 88b: transactional admin audit, last-admin race and step-up seam.

The user-admin role/activation change, password reset and force-logout
must write their required audit row in the same transaction as the store
change, guard the last admin without a count-then-write race, and honour
an installed step-up verifier.
"""

from __future__ import annotations

import multiprocessing
import threading
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from nx_auth.audit import AuditEvent, NullAuditSink
from nx_auth.install import audit_rows
from nx_auth.principal import Principal
from nx_auth.protocols import LastAdminError
from nx_auth.sqlalchemy_stores import (
    SqlAuditSink,
    SqlUserStore,
    create_all,
)
from nx_auth.stepup import StepUpAction, require_step_up
from nx_auth.testing import csrf_headers, make_test_app

ADMIN_EMAIL = "admin@example.com"
OTHER_EMAIL = "other@example.com"
SECOND_ADMIN_EMAIL = "second-admin@example.com"
PASSWORD = "correct-horse-battery"
NEW_PASSWORD = "another-strong-pass"


@pytest.fixture
def app() -> FastAPI:
    return make_test_app()


def register(client: TestClient, email: str = ADMIN_EMAIL) -> Any:
    response = client.post(
        "/api/v1/auth/register", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 201
    return response.json()


class AuditDownSink(SqlAuditSink):
    """Inserts the row then fails, proving both sides roll back together."""

    def record_in_session(self, session: Any, event: AuditEvent) -> None:
        super().record_in_session(session, event)
        raise RuntimeError("audit lane down")


class DenyStepUp:
    def __init__(self) -> None:
        self.actions: list[StepUpAction] = []

    def verify(
        self, *, request: Any, principal: Principal, action: StepUpAction
    ) -> bool:
        self.actions.append(action)
        return False


class AllowStepUp:
    def verify(
        self, *, request: Any, principal: Principal, action: StepUpAction
    ) -> bool:
        return True


def actions_of(app: FastAPI) -> list[dict[str, Any]]:
    return audit_rows(app.state.test_engine)


def test_role_change_audit_failure_rolls_back(app: FastAPI) -> None:
    with TestClient(app, raise_server_exceptions=False) as client:
        register(client)
        with TestClient(app) as other:
            plain = register(other, email=OTHER_EMAIL)
        before = app.state.auth.users.get(plain["id"])
        assert before is not None

        app.state.auth.audit = AuditDownSink(app.state.test_factory)
        failed = client.patch(
            f"/api/v1/admin/users/{plain['id']}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert failed.status_code == 500

        after = app.state.auth.users.get(plain["id"])
        assert after is not None
        assert after.is_admin is False
        assert after.token_version == before.token_version
        # the audit insert happened before the sink raised and rolled back too
        assert not any(row["action"] == "admin.user_update" for row in actions_of(app))


def test_reset_password_audit_failure_rolls_back(app: FastAPI) -> None:
    with TestClient(app, raise_server_exceptions=False) as client:
        register(client)
        with TestClient(app) as other:
            plain = register(other, email=OTHER_EMAIL)
        users = app.state.auth.users
        before = users.get(plain["id"])
        assert before is not None

        app.state.auth.audit = AuditDownSink(app.state.test_factory)
        failed = client.post(
            f"/api/v1/admin/users/{plain['id']}/reset-password",
            json={"new_password": NEW_PASSWORD},
            headers=csrf_headers(client),
        )
        assert failed.status_code == 500

        after = users.get(plain["id"])
        assert after is not None
        assert after.password_hash == before.password_hash
        assert after.token_version == before.token_version
        assert after.failed_login_attempts == before.failed_login_attempts
        assert not any(row["action"] == "admin.password_reset" for row in actions_of(app))


def test_force_logout_audit_failure_rolls_back(app: FastAPI) -> None:
    with TestClient(app, raise_server_exceptions=False) as client:
        register(client)
        with TestClient(app) as other:
            plain = register(other, email=OTHER_EMAIL)
        users = app.state.auth.users
        before = users.get(plain["id"])
        assert before is not None

        app.state.auth.audit = AuditDownSink(app.state.test_factory)
        failed = client.post(
            f"/api/v1/admin/users/{plain['id']}/force-logout",
            headers=csrf_headers(client),
        )
        assert failed.status_code == 500

        after = users.get(plain["id"])
        assert after is not None
        assert after.token_version == before.token_version
        assert not any(row["action"] == "admin.force_logout" for row in actions_of(app))


def test_unconfigured_audit_sink_refuses_admin_mutation(app: FastAPI) -> None:
    with TestClient(app, raise_server_exceptions=False) as client:
        register(client)
        with TestClient(app) as other:
            plain = register(other, email=OTHER_EMAIL)
        before = app.state.auth.users.get(plain["id"])
        assert before is not None

        # NullAuditSink is best-effort only; a required admin audit must
        # not silently report success.
        app.state.auth.audit = NullAuditSink()
        failed = client.patch(
            f"/api/v1/admin/users/{plain['id']}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert failed.status_code == 500
        after = app.state.auth.users.get(plain["id"])
        assert after is not None
        assert after.is_admin is False
        assert after.token_version == before.token_version


def test_role_change_writes_bounded_audit_details(app: FastAPI) -> None:
    with TestClient(app) as client:
        admin = register(client)
        with TestClient(app) as other:
            plain = register(other, email=OTHER_EMAIL)
        changed = client.patch(
            f"/api/v1/admin/users/{plain['id']}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert changed.status_code == 200
    rows = [
        row for row in actions_of(app) if row["action"] == "admin.user_update"
    ]
    assert len(rows) == 1
    assert rows[0]["actor"] == admin["id"]
    assert rows[0]["resource"] == plain["id"]
    assert rows[0]["outcome"] == "ok"
    assert rows[0]["details"] == {"is_admin": "true"}


def test_last_active_admin_guard_counts_only_active_admins(app: FastAPI) -> None:
    with TestClient(app) as client:
        admin_a = register(client)
        with TestClient(app) as other:
            admin_b = register(other, email=SECOND_ADMIN_EMAIL)
        promoted = client.patch(
            f"/api/v1/admin/users/{admin_b['id']}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert promoted.status_code == 200
        users = app.state.auth.users
        # admin_b is an admin but not an active one: the old
        # count_admins() guard would see 2 and allow removing admin_a.
        users.set_active(admin_b["id"], False)
        assert users.count_admins() == 2

        for payload in ({"is_active": False}, {"is_admin": False}):
            denied = client.patch(
                f"/api/v1/admin/users/{admin_a['id']}",
                json=payload,
                headers=csrf_headers(client),
            )
            assert denied.status_code == 403, payload
        still_active = users.get(admin_a["id"])
        assert still_active is not None and still_active.is_active

        # Demoting the inactive admin is safe: no active admin is lost.
        demoted = client.patch(
            f"/api/v1/admin/users/{admin_b['id']}",
            json={"is_admin": False},
            headers=csrf_headers(client),
        )
        assert demoted.status_code == 200


def test_concurrent_mutual_demotion_keeps_one_admin(app: FastAPI) -> None:
    with TestClient(app) as first:
        admin_a = register(first)
        with TestClient(app) as second:
            admin_b = register(second, email=SECOND_ADMIN_EMAIL)
            promoted = first.patch(
                f"/api/v1/admin/users/{admin_b['id']}",
                json={"is_admin": True},
                headers=csrf_headers(first),
            )
            assert promoted.status_code == 200

    users = app.state.auth.users
    assert users.count_admins() == 2
    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    outcomes_lock = threading.Lock()

    def demote(target_id: str) -> None:
        barrier.wait()
        try:
            users.apply_user_mutation(
                target_id,
                is_admin=False,
                guard_last_admin=True,
                audit=app.state.auth.audit,
                audit_event=AuditEvent(
                    actor="race",
                    action="admin.user_update",
                    resource=target_id,
                    outcome="ok",
                ),
            )
            with outcomes_lock:
                outcomes.append("applied")
        except LastAdminError:
            with outcomes_lock:
                outcomes.append("blocked")

    threads = [
        threading.Thread(target=demote, args=(admin_a["id"],)),
        threading.Thread(target=demote, args=(admin_b["id"],)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert outcomes.count("applied") == 1
    assert outcomes.count("blocked") == 1
    assert users.count_admins() == 1
    assert len([user for user in users.list() if user.is_admin]) == 1


def test_step_up_verifier_gates_sensitive_mutations() -> None:
    deny = DenyStepUp()
    app = make_test_app(step_up_mode="mechanism", step_up=deny)
    with TestClient(app, raise_server_exceptions=False) as client:
        register(client)
        with TestClient(app) as other:
            plain = register(other, email=OTHER_EMAIL)
        users = app.state.auth.users
        denied = client.patch(
            f"/api/v1/admin/users/{plain['id']}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert denied.status_code == 403
        assert denied.json()["detail"] == {
            "code": "step_up_required",
            "action": "grant_admin",
        }
        assert deny.actions == [StepUpAction.GRANT_ADMIN]
        unchanged = users.get(plain["id"])
        assert unchanged is not None and unchanged.is_admin is False
        assert not any(row["action"] == "admin.user_update" for row in actions_of(app))

        reset = client.post(
            f"/api/v1/admin/users/{plain['id']}/reset-password",
            json={"new_password": NEW_PASSWORD},
            headers=csrf_headers(client),
        )
        assert reset.status_code == 403
        assert reset.json()["detail"]["action"] == "reset_credential"
        after_reset = users.get(plain["id"])
        assert after_reset is not None
        assert after_reset.password_hash == unchanged.password_hash

        logout = client.post(
            f"/api/v1/admin/users/{plain['id']}/force-logout",
            headers=csrf_headers(client),
        )
        assert logout.status_code == 403
        assert logout.json()["detail"]["action"] == "force_logout"
        after_logout = users.get(plain["id"])
        assert after_logout is not None
        assert after_logout.token_version == unchanged.token_version

        # A refusal is audited; the mutation audit row is not written.
        step_up_rows = [row for row in actions_of(app) if row["action"] == "auth.step_up"]
        assert {row["outcome"] for row in step_up_rows} == {"denied"}

        app.state.auth.step_up = AllowStepUp()
        allowed = client.patch(
            f"/api/v1/admin/users/{plain['id']}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert allowed.status_code == 200
        promoted = users.get(plain["id"])
        assert promoted is not None and promoted.is_admin is True


def test_require_step_up_route_dependency() -> None:
    app = make_test_app(step_up_mode="mechanism", step_up=AllowStepUp())

    @app.get("/probe/step-up")
    def probe(
        principal: Principal = Depends(
            require_step_up(StepUpAction.EXPORT)  # noqa: B008 - dependency factory
        ),
    ) -> dict[str, str]:
        return {"user": principal.user_id}

    with TestClient(app) as client:
        register(client)
        assert client.get("/probe/step-up").status_code == 200
        app.state.auth.step_up = DenyStepUp()
        denied = client.get("/probe/step-up")
        assert denied.status_code == 403
        assert denied.json()["detail"] == {
            "code": "step_up_required",
            "action": "export",
        }


def test_install_requires_explicit_step_up_mode() -> None:
    with pytest.raises(ValueError, match="requires step_up_mode"):
        make_test_app(step_up_mode=None)


def test_mechanism_requires_a_verifier() -> None:
    with pytest.raises(ValueError, match="requires a StepUpVerifier"):
        make_test_app(step_up_mode="mechanism")


def test_delta_rejects_a_verifier() -> None:
    with pytest.raises(ValueError, match="cannot take a StepUpVerifier"):
        make_test_app(step_up_mode="delta", step_up=AllowStepUp())


def _demote_worker(
    db_path: str, target_id: str, barrier: Any, queue: Any
) -> None:
    """Separate-process mutual demotion against one file-backed SQLite DB."""
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"timeout": 10, "check_same_thread": False},
    )
    factory = sessionmaker(engine)
    try:
        try:
            barrier.wait(timeout=10)
        except Exception as error:  # pragma: no cover - harness failure
            queue.put(f"error:{type(error).__name__}")
            return
        store = SqlUserStore(factory)
        sink = SqlAuditSink(factory)
        try:
            store.apply_user_mutation(
                target_id,
                is_admin=False,
                guard_last_admin=True,
                audit=sink,
                audit_event=AuditEvent(
                    actor="race",
                    action="admin.user_update",
                    resource=target_id,
                    outcome="ok",
                ),
            )
            queue.put("applied")
        except LastAdminError:
            queue.put("blocked")
    finally:
        engine.dispose()


def test_two_process_mutual_demotion_keeps_active_admin(tmp_path: Any) -> None:
    db_path = str(tmp_path / "race.db")
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"timeout": 10, "check_same_thread": False},
    )
    create_all(engine)
    factory = sessionmaker(engine)
    users = SqlUserStore(factory)
    admin_a = users.create(email="a@example.com", password_hash=None)
    admin_b = users.create(email="b@example.com", password_hash=None)
    users.set_admin(admin_b.id, True)
    assert users.count_admins() == 2
    engine.dispose()

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    queue = context.Queue()
    processes = [
        context.Process(target=_demote_worker, args=(db_path, user_id, barrier, queue))
        for user_id in (admin_a.id, admin_b.id)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=30)
    results = [queue.get(timeout=5) for _ in processes]
    assert sorted(results) == ["applied", "blocked"]

    verify_engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"timeout": 10, "check_same_thread": False},
    )
    try:
        verify_users = SqlUserStore(sessionmaker(verify_engine))
        assert verify_users.count_admins() == 1
        assert len([user for user in verify_users.list() if user.is_admin]) == 1
    finally:
        verify_engine.dispose()
