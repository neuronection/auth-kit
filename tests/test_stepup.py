"""The password step-up primitive (0.8.0; product-delta actions 0.9.0):
store, verifier, endpoint.

Covers the proof lifecycle end to end: a fresh password proof authorizes
exactly one action for one session family, until the TTL elapses; a wrong
password, a missing family or an expired proof fails closed; the delta mode
stays the explicit no-op and never mounts the endpoint.
"""

import logging
from datetime import timedelta
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from nx_auth.install import audit_rows
from nx_auth.principal import Principal
from nx_auth.stepup import (
    InMemoryStepUpStore,
    PasswordStepUpVerifier,
    StepUpAction,
    StepUpVerifier,
    require_step_up,
)
from nx_auth.testing import csrf_headers, make_test_app
from nx_auth.tokens import AuthMode, TokenKind, mint_token, now_utc

PASSWORD = "correct-horse-battery"
EMAIL = "owner@example.com"
OTHER_EMAIL = "second@example.com"


def _register(client: TestClient, email: str = EMAIL) -> Any:
    response = client.post(
        "/api/v1/auth/register", json={"email": email, "password": PASSWORD}
    )
    assert response.status_code == 201, response.text
    return response.json()


def _prove(client: TestClient, action: StepUpAction, password: str = PASSWORD) -> Any:
    return client.post(
        "/api/v1/auth/step-up",
        json={"action": action.value, "password": password},
        headers=csrf_headers(client),
    )


def _probe(app: FastAPI, action: StepUpAction) -> None:
    @app.get(f"/probe/{action.value}", dependencies=[Depends(require_step_up(action))])
    def probe() -> dict[str, bool]:
        return {"ok": True}


def test_password_proof_authorizes_an_admin_mutation() -> None:
    store = InMemoryStepUpStore()
    app = make_test_app(step_up_mode="mechanism", step_up_store=store)
    with TestClient(app) as client:
        _register(client)
        target = app.state.auth.users.create(email=OTHER_EMAIL, password_hash=None)
        denied = client.patch(
            f"/api/v1/admin/users/{target.id}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert denied.status_code == 403
        assert denied.json()["detail"] == {
            "code": "step_up_required",
            "action": "grant_admin",
        }

        proof = _prove(client, StepUpAction.GRANT_ADMIN)
        assert proof.status_code == 200, proof.text
        assert proof.json()["action"] == "grant_admin"
        assert "password" not in proof.json()

        allowed = client.patch(
            f"/api/v1/admin/users/{target.id}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert allowed.status_code == 200, allowed.text
        updated = app.state.auth.users.get(target.id)
        assert updated is not None and updated.is_admin is True


def test_proof_is_action_isolated_and_replayable_inside_the_ttl() -> None:
    app = make_test_app(step_up_mode="mechanism", step_up_store=InMemoryStepUpStore())
    for action in (
        StepUpAction.EXPORT,
        StepUpAction.DELETE,
        StepUpAction.AI_CONFIG,
        StepUpAction.PERSONA_ADMIN,
        StepUpAction.TOOL_CONNECTOR,
    ):
        _probe(app, action)
    with TestClient(app) as client:
        _register(client)
        assert client.get("/probe/export").status_code == 403
        assert _prove(client, StepUpAction.EXPORT).status_code == 200
        # The same proof is reusable inside the TTL (it is not consumed).
        assert client.get("/probe/export").status_code == 200
        assert client.get("/probe/export").status_code == 200
        # ... but never authorizes a different action.
        isolated = client.get("/probe/delete")
        assert isolated.status_code == 403
        assert isolated.json()["detail"] == {
            "code": "step_up_required",
            "action": "delete",
        }
        # The product-delta actions are independent of export/delete too.
        assert _prove(client, StepUpAction.AI_CONFIG).status_code == 200
        assert client.get("/probe/ai_config").status_code == 200
        for other in (StepUpAction.PERSONA_ADMIN, StepUpAction.TOOL_CONNECTOR):
            denied = client.get(f"/probe/{other.value}")
            assert denied.status_code == 403
            assert denied.json()["detail"] == {
                "code": "step_up_required",
                "action": other.value,
            }


@pytest.mark.parametrize(
    "action",
    [
        StepUpAction.AI_CONFIG,
        StepUpAction.PERSONA_ADMIN,
        StepUpAction.TOOL_CONNECTOR,
    ],
)
def test_product_delta_actions_round_trip_through_the_endpoint(
    action: StepUpAction,
) -> None:
    app = make_test_app(step_up_mode="mechanism", step_up_store=InMemoryStepUpStore())
    _probe(app, action)
    with TestClient(app) as client:
        _register(client)
        assert client.get(f"/probe/{action.value}").status_code == 403
        proof = _prove(client, action)
        assert proof.status_code == 200, proof.text
        assert proof.json()["action"] == action.value
        assert "password" not in proof.json()
        assert client.get(f"/probe/{action.value}").status_code == 200


def test_expired_proof_fails_closed() -> None:
    store = InMemoryStepUpStore()
    app = make_test_app(
        step_up_mode="mechanism",
        step_up=PasswordStepUpVerifier(store, ttl_seconds=0),
    )
    _probe(app, StepUpAction.EXPORT)
    with TestClient(app) as client:
        _register(client)
        assert _prove(client, StepUpAction.EXPORT).status_code == 200
        assert client.get("/probe/export").status_code == 403

    past = now_utc()
    store.register(
        family_id="family",
        action=StepUpAction.EXPORT,
        methods=["password"],
        issued_at=past,
        expires_at=past,
    )
    assert store.valid(family_id="family", action=StepUpAction.EXPORT, now=past) is False


def test_store_is_family_and_action_bound() -> None:
    store = InMemoryStepUpStore()
    now = now_utc()
    store.register(
        family_id="family-a",
        action=StepUpAction.EXPORT,
        methods=["password"],
        issued_at=now,
        expires_at=now,
    )
    # TTL zero: never valid, even for the matching family/action.
    assert store.valid(family_id="family-a", action=StepUpAction.EXPORT, now=now) is False
    store.register(
        family_id="family-a",
        action=StepUpAction.EXPORT,
        methods=["password"],
        issued_at=now,
        expires_at=now + timedelta(seconds=60),
    )
    assert store.valid(family_id="family-a", action=StepUpAction.EXPORT, now=now) is True
    assert store.valid(family_id="family-b", action=StepUpAction.EXPORT, now=now) is False
    assert store.valid(family_id="family-a", action=StepUpAction.DELETE, now=now) is False


def test_wrong_password_is_generic_and_never_leaks(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    store = InMemoryStepUpStore()
    app = make_test_app(step_up_mode="mechanism", step_up_store=store)
    with TestClient(app) as client:
        _register(client)
        secret_guess = "not-the-right-password"
        failed = _prove(client, StepUpAction.EXPORT, password=secret_guess)
        assert failed.status_code == 401
        assert failed.json()["detail"] == {"code": "step_up_failed"}
        assert store._proofs == {}

        rows = audit_rows(app.state.test_engine)
        denied = [
            row
            for row in rows
            if row["action"] == "auth.step_up" and row["outcome"] == "denied"
        ]
        assert denied, rows
        assert all("password" not in row["details"] for row in rows)
        assert secret_guess not in str(rows)
        assert secret_guess not in caplog.text

        assert _prove(client, StepUpAction.EXPORT).status_code == 200
        assert PASSWORD not in str(audit_rows(app.state.test_engine))
        assert PASSWORD not in caplog.text


def test_missing_family_fails_closed_with_step_up_unavailable() -> None:
    store = InMemoryStepUpStore()
    app = make_test_app(step_up_mode="mechanism", step_up_store=store)
    with TestClient(app) as client:
        user = _register(client)
        auth = app.state.auth
        record = auth.users.get(str(user["id"]))
        assert record is not None
        # A session token without a family claim: the proof cannot be
        # family-bound, so the endpoint refuses instead of minting one.
        token = mint_token(
            auth.ring,
            auth.config,
            kind=TokenKind.SESSION,
            sub=record.id,
            ver=record.token_version,
            auth_mode=AuthMode.PASSWORD,
            family_id=None,
        )
        client.cookies.clear()
        response = client.post(
            "/api/v1/auth/step-up",
            json={"action": "export", "password": PASSWORD},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 403
        assert response.json()["detail"] == {"code": "step_up_unavailable"}


def test_unknown_action_is_rejected_with_422() -> None:
    app = make_test_app(step_up_mode="mechanism", step_up_store=InMemoryStepUpStore())
    with TestClient(app) as client:
        _register(client)
        response = client.post(
            "/api/v1/auth/step-up",
            json={"action": "teleport", "password": PASSWORD},
            headers=csrf_headers(client),
        )
        assert response.status_code == 422


def test_step_up_requires_csrf_and_does_not_consume_a_password_attempt() -> None:
    store = InMemoryStepUpStore()
    app = make_test_app(step_up_mode="mechanism", step_up_store=store)
    with TestClient(app) as client:
        user = _register(client)
        # A cookie-authenticated POST without the double-submit echo is
        # refused by the CSRF middleware before the handler runs.
        missing = client.post(
            "/api/v1/auth/step-up",
            json={"action": "export", "password": "wrong"},
        )
        assert missing.status_code == 403
        assert missing.json()["detail"] == "CSRF token missing or invalid"
        record = app.state.auth.users.get(str(user["id"]))
        assert record is not None and record.failed_login_attempts == 0
        assert store.valid(
            family_id="whatever", action=StepUpAction.EXPORT, now=now_utc()
        ) is False


def test_step_up_rides_the_auth_rate_limit() -> None:
    app = make_test_app(
        step_up_mode="mechanism",
        step_up_store=InMemoryStepUpStore(),
        rate_per_minute=2,
    )
    with TestClient(app) as client:
        _register(client)  # consumes the first per-IP/per-email slot
        assert _prove(client, StepUpAction.EXPORT, password="wrong").status_code == 401
        throttled = _prove(client, StepUpAction.EXPORT, password="wrong")
        assert throttled.status_code == 429
        assert throttled.headers.get("Retry-After") is not None


def test_step_up_shares_the_login_lockout_counter() -> None:
    app = make_test_app(
        step_up_mode="mechanism",
        step_up_store=InMemoryStepUpStore(),
        lockout_threshold=2,
    )
    with TestClient(app) as client:
        _register(client)
        assert _prove(client, StepUpAction.EXPORT, password="wrong").status_code == 401
        assert _prove(client, StepUpAction.EXPORT, password="wrong").status_code == 423
        # The correct password is refused while the account is locked.
        assert _prove(client, StepUpAction.EXPORT).status_code == 423


def test_delta_stays_the_explicit_no_op_and_has_no_endpoint() -> None:
    app = make_test_app(step_up_mode="delta")
    _probe(app, StepUpAction.AI_CONFIG)
    with TestClient(app) as client:
        _register(client)
        # Delta performs no check for any action, old or new.
        assert client.get("/probe/ai_config").status_code == 200
        target = app.state.auth.users.create(email=OTHER_EMAIL, password_hash=None)
        allowed = client.patch(
            f"/api/v1/admin/users/{target.id}",
            json={"is_admin": True},
            headers=csrf_headers(client),
        )
        assert allowed.status_code == 200, allowed.text
        for action in ("export", "ai_config", "persona_admin", "tool_connector"):
            assert (
                client.post(
                    "/api/v1/auth/step-up",
                    json={"action": action, "password": PASSWORD},
                    headers=csrf_headers(client),
                ).status_code
                == 404
            )

    with pytest.raises(ValueError, match="cannot take a step_up_store"):
        make_test_app(step_up_mode="delta", step_up_store=InMemoryStepUpStore())


def test_install_resolves_the_password_mechanism_from_either_argument() -> None:
    store = InMemoryStepUpStore()
    from_store = make_test_app(step_up_mode="mechanism", step_up_store=store)
    assert isinstance(from_store.state.auth.step_up, PasswordStepUpVerifier)
    assert isinstance(from_store.state.auth.step_up, StepUpVerifier)
    assert from_store.state.auth.step_up.store is store

    verifier = PasswordStepUpVerifier(store)
    from_verifier = make_test_app(step_up_mode="mechanism", step_up=verifier)
    assert from_verifier.state.auth.step_up_store is store


class _AllowStepUp:
    def verify(
        self, *, request: object, principal: Principal, action: StepUpAction
    ) -> bool:
        return True


def test_install_refuses_a_custom_verifier_with_a_password_store() -> None:
    custom: StepUpVerifier = _AllowStepUp()
    with pytest.raises(ValueError, match="PasswordStepUpVerifier"):
        make_test_app(
            step_up_mode="mechanism",
            step_up=custom,
            step_up_store=InMemoryStepUpStore(),
        )
    with pytest.raises(ValueError, match="different stores"):
        make_test_app(
            step_up_mode="mechanism",
            step_up=PasswordStepUpVerifier(InMemoryStepUpStore()),
            step_up_store=InMemoryStepUpStore(),
        )
