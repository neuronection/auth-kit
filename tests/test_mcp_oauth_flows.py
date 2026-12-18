"""PKCE/authorization code, device grant, redirects, consent HTTP surface."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from nx_auth.config import AuthConfig
from nx_auth.install import _default_route_rules
from nx_auth.mcp_oauth import (
    AUTHORIZE_PATH,
    CONSENT_PATH,
    DEVICE_AUTHORIZATION_PATH,
    STUDY_SCOPES,
    TOKEN_PATH,
    InMemoryOAuthStores,
    McpSigningKeys,
    OAuthClientRecord,
    OAuthProtocolError,
    OAuthService,
    canonical_resource,
    hash_secret,
    mcp_oauth_route_rules,
    mount_mcp_oauth,
    new_pkce_verifier,
    pkce_s256_challenge,
    user_code_hash,
    validate_loopback_redirect_uri,
    verify_pkce,
)
from nx_auth.principal import Principal
from nx_auth.stepup import StepUpAction
from nx_auth.testing import csrf_headers, make_test_app

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
ISSUER = "https://app.example.com"
REDIRECT = "http://127.0.0.1:43210/cb"
IPV6_REDIRECT = "http://[::1]:43210/cb"


class FakeStepUp:
    def __init__(self, allowed: bool) -> None:
        self.allowed = allowed
        self.actions: list[StepUpAction] = []

    def verify(self, *, request: Request, principal: Principal, action: StepUpAction) -> bool:
        del request, principal
        self.actions.append(action)
        return self.allowed


def _service(
    *,
    stores: InMemoryOAuthStores | None = None,
    keys: McpSigningKeys | None = None,
    consent_rate_per_minute: int = 10,
) -> tuple[OAuthService, InMemoryOAuthStores, McpSigningKeys]:
    stores = stores or InMemoryOAuthStores()
    if not stores.epochs.is_initialized():
        stores.epochs.initialize(now=NOW)
    if stores.clients.get_client("native-1") is None:
        stores.clients.register(
            OAuthClientRecord(
                client_id="native-1",
                name="Native",
                redirect_uris=(REDIRECT, IPV6_REDIRECT),
                scopes=STUDY_SCOPES,
            )
        )
    keys = keys or McpSigningKeys.generate(kid="k1", now=NOW)
    service = OAuthService(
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
        consent_rate_per_minute=consent_rate_per_minute,
    )
    return service, stores, keys


def _auth_params(verifier: str, **overrides: str) -> dict[str, str]:
    params = {
        "response_type": "code",
        "client_id": "native-1",
        "redirect_uri": REDIRECT,
        "state": "state-1",
        "scope": "study.read",
        "resource": canonical_resource(ISSUER),
        "code_challenge": pkce_s256_challenge(verifier),
        "code_challenge_method": "S256",
    }
    params.update(overrides)
    return params


def _oauth_app(
    service: OAuthService, *, step_up_mode: str = "delta", step_up: Any = None
) -> FastAPI:
    config = AuthConfig(iss="testkit")
    rules = [
        *_default_route_rules(config),
        *mcp_oauth_route_rules(remote_enabled=True),
    ]
    app = make_test_app(
        route_rules=rules,
        step_up_mode=step_up_mode,  # type: ignore[arg-type]
        step_up=step_up,
    )
    assert mount_mcp_oauth(app, service=service, remote_enabled=True) is True
    return app


def test_pkce_s256_and_wrong_verifier_plain_rejected() -> None:
    verifier = new_pkce_verifier()
    challenge = pkce_s256_challenge(verifier)
    assert verify_pkce(verifier, challenge, "S256")
    assert not verify_pkce(verifier, challenge, "plain")
    assert not verify_pkce("wrong-verifier-" + "a" * 30, challenge, "S256")
    with pytest.raises(ValueError):
        pkce_s256_challenge("short")

    service, _, _ = _service()
    with pytest.raises(OAuthProtocolError) as info:
        service.validate_authorization_request(
            _auth_params(verifier, code_challenge_method="plain")
        )
    assert info.value.code == "invalid_request"
    with pytest.raises(OAuthProtocolError):
        service.validate_authorization_request(_auth_params(verifier, code_challenge="short"))
    with pytest.raises(OAuthProtocolError):
        service.validate_authorization_request(_auth_params(verifier, code_challenge_method=""))

    request = service.validate_authorization_request(_auth_params(verifier))
    issued = service.issue_authorization_code(request, user_id="user-1", now=NOW)
    with pytest.raises(OAuthProtocolError) as info:
        service.exchange_authorization_code(
            code=issued.code,
            client_id="native-1",
            redirect_uri=REDIRECT,
            code_verifier="wrong-verifier-" + "b" * 30,
            now=NOW,
        )
    assert info.value.code == "invalid_grant"
    # The code was consumed by the failed attempt (one-shot).
    with pytest.raises(OAuthProtocolError):
        service.exchange_authorization_code(
            code=issued.code,
            client_id="native-1",
            redirect_uri=REDIRECT,
            code_verifier=verifier,
            now=NOW,
        )


def test_loopback_redirects_exact_never_localhost() -> None:
    validate_loopback_redirect_uri(REDIRECT)
    validate_loopback_redirect_uri(IPV6_REDIRECT)
    validate_loopback_redirect_uri("http://127.0.0.1/cb")
    for bad in (
        "http://localhost:43210/cb",
        "http://127.0.0.2:43210/cb",
        "http://127.0.0.1:43210/cb?x=1",
        "http://127.0.0.1:43210/cb#frag",
        "http://user@127.0.0.1:43210/cb",
        "http://[::1:43210/cb",
        "https://app.example.com/cb",
        "http://127.0.0.1:99999/cb",
    ):
        with pytest.raises(OAuthProtocolError):
            validate_loopback_redirect_uri(bad)

    service, _, _ = _service()
    verifier = new_pkce_verifier()
    for redirect in (
        "http://localhost:43210/cb",
        "http://127.0.0.1:9999/cb",
        "http://127.0.0.1:43210/other",
    ):
        with pytest.raises(OAuthProtocolError):
            service.validate_authorization_request(_auth_params(verifier, redirect_uri=redirect))
    request = service.validate_authorization_request(
        _auth_params(verifier, redirect_uri=IPV6_REDIRECT)
    )
    assert request.redirect_uri == IPV6_REDIRECT


def test_state_iss_callback_and_code_ttl_and_one_shot() -> None:
    service, _, _ = _service()
    verifier = new_pkce_verifier()
    request = service.validate_authorization_request(_auth_params(verifier))
    issued = service.issue_authorization_code(request, user_id="user-1", now=NOW)
    assert issued.issuer == ISSUER
    assert issued.state == "state-1"
    code, state, issuer = service.validate_authorization_callback(
        {"code": issued.code, "state": "state-1", "iss": ISSUER},
        expected_state="state-1",
    )
    assert (code, state, issuer) == (issued.code, "state-1", ISSUER)
    with pytest.raises(OAuthProtocolError):
        service.validate_authorization_callback(
            {"code": issued.code, "state": "wrong", "iss": ISSUER},
            expected_state="state-1",
        )
    with pytest.raises(OAuthProtocolError):
        service.validate_authorization_callback(
            {"code": issued.code, "state": "state-1", "iss": "https://evil.example"},
            expected_state="state-1",
        )
    with pytest.raises(OAuthProtocolError) as info:
        service.validate_authorization_callback(
            {"error": "access_denied", "state": "state-1", "iss": ISSUER},
            expected_state="state-1",
        )
    assert info.value.code == "access_denied"

    pair = service.exchange_authorization_code(
        code=issued.code,
        client_id="native-1",
        redirect_uri=REDIRECT,
        code_verifier=verifier,
        iss=ISSUER,
        now=NOW,
    )
    assert pair.access_token
    assert pair.scope == "study.read"

    replay_req = service.validate_authorization_request(_auth_params(verifier))
    replay_code = service.issue_authorization_code(replay_req, user_id="user-1", now=NOW)
    with pytest.raises(OAuthProtocolError):
        service.exchange_authorization_code(
            code=replay_code.code,
            client_id="native-1",
            redirect_uri=REDIRECT,
            code_verifier=verifier,
            now=NOW + timedelta(seconds=301),
        )

    with pytest.raises(OAuthProtocolError):
        service.validate_authorization_request(_auth_params(verifier, state=""))
    with pytest.raises(OAuthProtocolError) as info:
        service.validate_authorization_request(
            _auth_params(verifier, resource="https://other.example/api/v1/mcp-server")
        )
    assert info.value.code == "invalid_target"
    with pytest.raises(OAuthProtocolError):
        service.validate_authorization_request(
            _auth_params(verifier, scope="study.read career.read")
        )


def test_device_grant_flow_ttl_poll_slow_down_deny_expiry_and_hash() -> None:
    service, stores, _ = _service()
    auth = service.start_device_authorization(client_id="native-1", scope="study.read", now=NOW)
    assert len(auth.device_code) >= 40
    assert len(auth.user_code.replace("-", "")) == 12
    assert auth.user_code not in auth.verification_uri
    assert auth.expires_in == 600
    assert auth.interval == 5
    record = stores.device_codes.get_by_device_code(hash_secret(auth.device_code))
    assert record is not None
    assert auth.device_code not in record.device_code_hash
    assert auth.user_code.replace("-", "") not in record.user_code_hash
    assert record.user_code_hash == user_code_hash(auth.user_code)

    with pytest.raises(OAuthProtocolError) as pending:
        service.poll_device_token(device_code=auth.device_code, client_id="native-1", now=NOW)
    assert pending.value.code == "authorization_pending"
    with pytest.raises(OAuthProtocolError) as slow:
        service.poll_device_token(device_code=auth.device_code, client_id="native-1", now=NOW)
    assert slow.value.code == "slow_down"
    preview = service.preview_device_consent(auth.user_code, now=NOW)
    assert preview.client_id == "native-1"
    assert preview.scope == ("study.read",)
    record = service.decide_device_consent(
        auth.user_code,
        user_id="user-1",
        approve=True,
        binding_id="binding-1",
        now=NOW,
    )
    assert record.status == "approved"
    pair = service.poll_device_token(
        device_code=auth.device_code,
        client_id="native-1",
        now=NOW + timedelta(seconds=30),
    )
    assert pair.access_token
    with pytest.raises(OAuthProtocolError) as reused:
        service.poll_device_token(
            device_code=auth.device_code,
            client_id="native-1",
            now=NOW + timedelta(seconds=31),
        )
    assert reused.value.code == "invalid_grant"

    denied_device = service.start_device_authorization(
        client_id="native-1", scope="study.read", now=NOW
    )
    service.decide_device_consent(denied_device.user_code, user_id="user-1", approve=False, now=NOW)
    with pytest.raises(OAuthProtocolError) as denied:
        service.poll_device_token(
            device_code=denied_device.device_code, client_id="native-1", now=NOW
        )
    assert denied.value.code == "access_denied"

    expired_device = service.start_device_authorization(
        client_id="native-1", scope="study.read", now=NOW
    )
    with pytest.raises(OAuthProtocolError) as expired:
        service.poll_device_token(
            device_code=expired_device.device_code,
            client_id="native-1",
            now=NOW + timedelta(seconds=601),
        )
    assert expired.value.code == "expired_token"
    with pytest.raises(OAuthProtocolError):
        service.decide_device_consent(
            expired_device.user_code,
            user_id="user-1",
            approve=True,
            now=NOW + timedelta(seconds=601),
        )


def test_device_consent_brute_force_rate_limited() -> None:
    service, _, _ = _service(consent_rate_per_minute=2)
    for _ in range(2):
        with pytest.raises(OAuthProtocolError) as info:
            service.decide_device_consent("AAAA-BBBB-CCCC", user_id="user-1", approve=True, now=NOW)
        assert info.value.code == "invalid_grant"
    with pytest.raises(OAuthProtocolError) as info:
        service.decide_device_consent("AAAA-BBBB-CCCC", user_id="user-1", approve=True, now=NOW)
    assert info.value.code == "too_many_requests"
    assert info.value.status == 429


def test_http_token_device_revoke_authorize_no_store_and_query_rules() -> None:
    service, _stores, _ = _service()
    app = _oauth_app(service)
    with TestClient(app) as client:
        started = client.post(
            DEVICE_AUTHORIZATION_PATH,
            data={"client_id": "native-1", "scope": "study.read"},
        )
        assert started.status_code == 200, started.text
        assert started.headers["cache-control"] == "no-store"
        body = started.json()
        assert body["verification_uri"] == f"{ISSUER}/api/v1/oauth/consent"
        assert "user_code" not in body["verification_uri"]

        pending = client.post(
            TOKEN_PATH,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": "native-1",
                "device_code": body["device_code"],
            },
        )
        assert pending.status_code == 400
        assert pending.json()["error"] == "authorization_pending"
        assert pending.headers["cache-control"] == "no-store"

        service.decide_device_consent(
            body["user_code"], user_id="user-1", approve=True, binding_id="binding-1"
        )
        token_response = client.post(
            TOKEN_PATH,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": "native-1",
                "device_code": body["device_code"],
            },
        )
        assert token_response.status_code == 200, token_response.text
        assert token_response.headers["cache-control"] == "no-store"
        token_body = token_response.json()
        assert token_body["token_type"] == "Bearer"
        assert token_body["access_token"] and token_body["refresh_token"]

        refreshed = client.post(
            TOKEN_PATH,
            data={
                "grant_type": "refresh_token",
                "client_id": "native-1",
                "refresh_token": token_body["refresh_token"],
            },
        )
        assert refreshed.status_code == 200, refreshed.text

        # Credentials/codes in query are refused; oversized bodies refused.
        query_attempt = client.post(
            f"{TOKEN_PATH}?code=leak", data={"grant_type": "authorization_code"}
        )
        assert query_attempt.status_code == 400
        assert query_attempt.headers["cache-control"] == "no-store"
        big = client.post(
            TOKEN_PATH,
            content=b"grant_type=" + b"a" * (17 * 1024),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert big.status_code == 413
        assert big.headers["cache-control"] == "no-store"

        revoked = client.post(
            "/api/v1/oauth/revoke",
            data={"token": token_body["refresh_token"], "client_id": "native-1"},
        )
        assert revoked.status_code == 200
        assert revoked.json() == {}
        assert revoked.headers["cache-control"] == "no-store"

        verifier = new_pkce_verifier()
        params = _auth_params(verifier)
        authorize = client.get(
            AUTHORIZE_PATH,
            params=params,
            follow_redirects=False,
        )
        assert authorize.status_code == 302
        assert authorize.headers["location"].startswith(f"{ISSUER}{CONSENT_PATH}?")
        query_keys = {
            item.split("=", 1)[0]
            for item in authorize.headers["location"].split("?", 1)[1].split("&")
        }
        assert "code" not in query_keys
        assert "access_token" not in query_keys
        assert "token" not in query_keys
        assert authorize.headers["cache-control"] == "no-store"

        bad_redirect = client.get(
            AUTHORIZE_PATH,
            params=_auth_params(verifier, redirect_uri="http://localhost:43210/cb"),
        )
        assert bad_redirect.status_code == 400


def test_consent_http_requires_session_csrf_and_step_up() -> None:
    service, _, _ = _service()
    device = service.start_device_authorization(client_id="native-1", scope="study.read", now=NOW)
    step_up = FakeStepUp(allowed=False)
    app = _oauth_app(service, step_up_mode="mechanism", step_up=step_up)
    with TestClient(app) as client:
        assert client.get(CONSENT_PATH).status_code == 401
        assert (
            client.post(
                CONSENT_PATH,
                json={"user_code": device.user_code, "decision": "approve"},
            ).status_code
            == 401
        )
        registered = client.post(
            "/api/v1/auth/register",
            json={"email": "consent@example.com", "password": "correct-horse-battery"},
        )
        assert registered.status_code == 201
        page = client.get(CONSENT_PATH, headers={"Accept": "application/json"})
        assert page.status_code == 200
        assert page.headers["cache-control"] == "no-store"
        assert page.json()["consent"] is True
        no_csrf = client.post(
            CONSENT_PATH,
            json={"user_code": device.user_code, "decision": "approve"},
        )
        assert no_csrf.status_code == 403
        headers = csrf_headers(client, app.state.auth.config)
        refused_step_up = client.post(
            CONSENT_PATH,
            json={"user_code": device.user_code, "decision": "approve"},
            headers=headers,
        )
        assert refused_step_up.status_code == 403
        assert refused_step_up.json()["detail"]["code"] == "step_up_required"
        assert step_up.actions == [StepUpAction.TOOL_CONNECTOR]
        step_up.allowed = True
        approved = client.post(
            CONSENT_PATH,
            json={"user_code": device.user_code, "decision": "approve"},
            headers=headers,
        )
        assert approved.status_code == 200, approved.text
        assert approved.json()["status"] == "approved"
        assert approved.headers["cache-control"] == "no-store"
