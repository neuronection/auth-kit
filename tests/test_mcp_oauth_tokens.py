"""MCP access JWT, refresh families, replay/revocation and mixed 403."""

from __future__ import annotations

import base64
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt as pyjwt
import pytest
from fastapi.testclient import TestClient
from joserfc import jwk

from nx_auth.config import AuthConfig
from nx_auth.cookies import cookie_names
from nx_auth.install import _default_route_rules
from nx_auth.mcp_oauth import (
    CANONICAL_MCP_PATH,
    FUTURE_IAT_SKEW_SECONDS,
    STUDY_SCOPES,
    InMemoryOAuthStores,
    McpSigningKeys,
    McpTokenError,
    OAuthClientRecord,
    OAuthProtocolError,
    OAuthService,
    StoreUnavailable,
    canonical_resource,
    mcp_oauth_route_rules,
    mint_mcp_access_token,
    normalize_issuer,
    parse_scope,
    verify_mcp_access_token,
)
from nx_auth.testing import make_test_app, make_test_keyring

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
ISSUER = "https://app.example.com"
REDIRECT = "http://127.0.0.1:43210/cb"


def _stores() -> InMemoryOAuthStores:
    stores = InMemoryOAuthStores()
    stores.epochs.initialize(now=NOW)
    stores.clients.register(
        OAuthClientRecord(
            client_id="native-1",
            name="Native",
            redirect_uris=(REDIRECT,),
            scopes=STUDY_SCOPES,
        )
    )
    return stores


def _service(stores: InMemoryOAuthStores, keys: McpSigningKeys) -> OAuthService:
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


def _token(
    keys: McpSigningKeys,
    *,
    now: datetime = NOW,
    scope: str = "study.read",
    ttl: int = 300,
    issuer: str = ISSUER,
    subject: str = "user-1",
    binding_id: str = "binding-1",
    client_id: str = "native-1",
    cnf_jkt: str | None = None,
) -> str:
    token, _ = mint_mcp_access_token(
        keys,
        issuer=issuer,
        subject=subject,
        binding_id=binding_id,
        client_id=client_id,
        scope=scope,
        allowed_scopes=STUDY_SCOPES,
        ttl_seconds=ttl,
        cnf_jkt=cnf_jkt,
        now=now,
    )
    return token


def _b64(value: dict[str, Any]) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _pair(service: OAuthService) -> Any:
    from nx_auth.mcp_oauth import new_pkce_verifier, pkce_s256_challenge

    verifier = new_pkce_verifier()
    request = service.validate_authorization_request(
        {
            "response_type": "code",
            "client_id": "native-1",
            "redirect_uri": REDIRECT,
            "state": "state-1",
            "scope": "study.read",
            "resource": canonical_resource(ISSUER),
            "code_challenge": pkce_s256_challenge(verifier),
            "code_challenge_method": "S256",
        }
    )
    issued = service.issue_authorization_code(
        request, user_id="user-1", binding_id="binding-1", now=NOW
    )
    return service.exchange_authorization_code(
        code=issued.code,
        client_id="native-1",
        redirect_uri=REDIRECT,
        code_verifier=verifier,
        now=NOW,
    )


def test_access_jwt_exact_claims_es256_and_key_separation() -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    token = _token(keys)
    header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "==").decode("utf-8"))
    assert header["alg"] == "ES256"
    assert header["kid"] == "k1"
    assert header["typ"] == "JWT"
    claims = pyjwt.decode(token, options={"verify_signature": False})
    assert claims["iss"] == ISSUER
    assert claims["aud"] == f"{ISSUER}{CANONICAL_MCP_PATH}"
    assert claims["sub"] == "user-1"
    assert claims["token_kind"] == "mcp_access"
    assert claims["binding_id"] == "binding-1"
    assert claims["client_id"] == "native-1"
    assert claims["scope"] == "study.read"
    assert claims["exp"] - claims["iat"] <= 300
    assert claims["jti"]
    assert "cnf" not in claims
    verified = verify_mcp_access_token(
        keys, token, issuer=ISSUER, allowed_scopes=STUDY_SCOPES, now=NOW
    )
    assert verified.subject == "user-1"
    assert verified.scopes == ("study.read",)
    assert verified.expires_at == datetime.fromtimestamp(claims["exp"], UTC)
    # Separate key material: the three-key KeyRing never verifies an MCP JWT.
    with pytest.raises(pyjwt.PyJWTError):
        pyjwt.decode(
            token,
            make_test_keyring().session_key,
            algorithms=["HS256"],
        )


def test_future_iat_small_skew_boundary() -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    token = _token(keys, now=NOW)
    assert FUTURE_IAT_SKEW_SECONDS == 60
    assert (
        verify_mcp_access_token(
            keys,
            token,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW - timedelta(seconds=60),
        ).subject
        == "user-1"
    )
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys,
            token,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW - timedelta(seconds=61),
        )
    assert info.value.code == "invalid_token"
    assert info.value.description == "iat is too far in the future"
    # Future-issued token: 60s ahead accepted, 61s rejected.
    ahead_60 = _token(keys, now=NOW + timedelta(seconds=60))
    assert (
        verify_mcp_access_token(
            keys, ahead_60, issuer=ISSUER, allowed_scopes=STUDY_SCOPES, now=NOW
        ).subject
        == "user-1"
    )
    ahead_61 = _token(keys, now=NOW + timedelta(seconds=61))
    with pytest.raises(McpTokenError):
        verify_mcp_access_token(keys, ahead_61, issuer=ISSUER, allowed_scopes=STUDY_SCOPES, now=NOW)


def test_direct_helpers_default_to_closed_scopes() -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    with pytest.raises(ValueError):
        mint_mcp_access_token(
            keys,
            issuer=ISSUER,
            subject="user-1",
            binding_id="binding-1",
            client_id="native-1",
            scope="unknown.scope",
            now=NOW,
        )
    token, _ = mint_mcp_access_token(
        keys,
        issuer=ISSUER,
        subject="user-1",
        binding_id="binding-1",
        client_id="native-1",
        scope="study.read",
        now=NOW,
    )
    assert verify_mcp_access_token(keys, token, issuer=ISSUER, now=NOW).scopes == ("study.read",)
    custom, _ = mint_mcp_access_token(
        keys,
        issuer=ISSUER,
        subject="user-1",
        binding_id="binding-1",
        client_id="native-1",
        scope="custom.scope",
        allowed_scopes=("custom.scope",),
        now=NOW,
    )
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(keys, custom, issuer=ISSUER, now=NOW)
    assert info.value.code == "invalid_scope"
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    with pytest.raises(ValueError):
        _token(keys, ttl=301)
    with pytest.raises(ValueError):
        _token(keys, ttl=0)
    with pytest.raises(ValueError):
        _token(keys, scope="*")
    with pytest.raises(ValueError):
        _token(keys, scope="study.*")
    with pytest.raises(ValueError):
        _token(keys, scope="career.read")
    with pytest.raises(ValueError):
        parse_scope("study.read study.read", allowed=STUDY_SCOPES)
    with pytest.raises(ValueError):
        normalize_issuer("")
    with pytest.raises(ValueError):
        normalize_issuer("https://app.example.com/path?x=1")


def test_access_token_issuer_audience_expiry_alg_and_kid_rejections() -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    token = _token(keys)
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys, token, issuer="https://other.example", allowed_scopes=STUDY_SCOPES, now=NOW
        )
    assert info.value.code == "invalid_issuer"
    wrong_aud = dict(pyjwt.decode(token, options={"verify_signature": False}))
    wrong_aud["aud"] = "https://app.example.com/other"
    forged = _token(keys)
    with pytest.raises(McpTokenError):
        verify_mcp_access_token(
            keys,
            forged,
            issuer=ISSUER,
            resource="https://app.example.com/api/v1/mcp-server/",
            allowed_scopes=STUDY_SCOPES,
            now=NOW,
        )
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys,
            token,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW + timedelta(seconds=301),
        )
    assert info.value.code == "expired"
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys, token, issuer=ISSUER, allowed_scopes=("career.read",), now=NOW
        )
    assert info.value.code == "invalid_scope"

    header = _b64({"alg": "HS256", "typ": "JWT", "kid": "k1"})
    payload = _b64(pyjwt.decode(token, options={"verify_signature": False}))
    hs_token = f"{header}.{payload}.{_b64({'sig': 'x'})}"
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(keys, hs_token, issuer=ISSUER, allowed_scopes=STUDY_SCOPES, now=NOW)
    assert info.value.code == "invalid_alg"

    none_header = _b64({"alg": "none", "typ": "JWT", "kid": "k1"})
    none_token = f"{none_header}.{payload}."
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys, none_token, issuer=ISSUER, allowed_scopes=STUDY_SCOPES, now=NOW
        )
    assert info.value.code == "invalid_alg"

    unknown_keys = McpSigningKeys.generate(kid="other", now=NOW)
    unknown_token = _token(unknown_keys)
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys, unknown_token, issuer=ISSUER, allowed_scopes=STUDY_SCOPES, now=NOW
        )
    assert info.value.code == "unknown_kid"
    assert info.value.status == 401

    same_kid_forged = McpSigningKeys(active_kid="k1", active_key=jwk.generate_key("EC", "P-256"))
    forged_token = _token(same_kid_forged)
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys, forged_token, issuer=ISSUER, allowed_scopes=STUDY_SCOPES, now=NOW
        )
    assert info.value.code == "invalid_token"


def test_dpop_bound_token_rejected_as_bearer_and_dpop_required() -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    bound = _token(keys, cnf_jkt="thumbprint-1")
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(keys, bound, issuer=ISSUER, allowed_scopes=STUDY_SCOPES, now=NOW)
    assert info.value.code == "invalid_token"
    bearer = _token(keys)
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys,
            bearer,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW,
            dpop_required=True,
        )
    assert info.value.code == "invalid_token"


def test_replay_store_and_outage_fail_closed() -> None:
    stores = _stores()
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    token = _token(keys)
    assert (
        verify_mcp_access_token(
            keys,
            token,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW,
            replay_store=stores.replay,
        ).subject
        == "user-1"
    )
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys,
            token,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW,
            replay_store=stores.replay,
        )
    assert info.value.code == "replay"
    stores.set_available(False)
    other = _token(keys)
    with pytest.raises(StoreUnavailable):
        verify_mcp_access_token(
            keys,
            other,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW,
            replay_store=stores.replay,
        )


def test_refresh_rotation_reuse_lost_response_and_live_revoke() -> None:
    stores = _stores()
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    service = _service(stores, keys)
    pair = _pair(service)
    rotated = service.refresh(refresh_token=pair.refresh_token, client_id="native-1", now=NOW)
    assert rotated.refresh_token != pair.refresh_token
    assert rotated.family_id == pair.family_id
    # Lost response: retrying the old token is reuse -> family revoked.
    with pytest.raises(OAuthProtocolError) as info:
        service.refresh(refresh_token=pair.refresh_token, client_id="native-1", now=NOW)
    assert info.value.code == "invalid_grant"
    assert stores.epochs.current_epoch() == 2
    with pytest.raises(OAuthProtocolError):
        service.refresh(refresh_token=rotated.refresh_token, client_id="native-1", now=NOW)

    pair2 = _pair(service)
    service.revoke(token=pair2.refresh_token, client_id="native-1", now=NOW)
    with pytest.raises(OAuthProtocolError):
        service.refresh(refresh_token=pair2.refresh_token, client_id="native-1", now=NOW)

    pair3 = _pair(service)
    service.revoke(token=pair3.access_token, client_id="native-1", now=NOW)
    with pytest.raises(McpTokenError) as revoked_info:
        verify_mcp_access_token(
            keys,
            pair3.access_token,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW,
            revocation_store=stores.revocations,
        )
    assert revoked_info.value.code == "revoked"


def test_access_token_epoch_claim_rejected_after_restore_and_key_removal() -> None:
    stores = _stores()
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    service = _service(stores, keys)
    pair = _pair(service)
    assert (
        service.verify_access_token(pair.access_token, now=NOW, replay=False).binding_id
        == "binding-1"
    )

    new_epoch = stores.epochs.bump_epoch("restore", now=NOW)
    stores.revocations.revoke_all("restore", before_epoch=new_epoch)
    with pytest.raises(McpTokenError) as info:
        service.verify_access_token(pair.access_token, now=NOW, replay=False)
    assert info.value.code == "revoked"

    # Key removal bumps the epoch and invalidates in-flight access JWTs too.
    pair2 = _pair(service)
    replacement = jwk.generate_key("EC", "P-256")
    keys.rotate(replacement, "k2", now=NOW)
    assert (
        service.verify_access_token(pair2.access_token, now=NOW, replay=False).binding_id
        == "binding-1"
    )
    assert (
        keys.remove("k1", epoch_store=stores.epochs, revocation_store=stores.revocations, now=NOW)
        is True
    )
    with pytest.raises(McpTokenError):
        service.verify_access_token(pair2.access_token, now=NOW, replay=False)


def test_refresh_concurrent_rotation_and_epoch_mid_flight() -> None:
    stores = _stores()
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    service = _service(stores, keys)
    pair = _pair(service)
    barrier = threading.Barrier(2)

    def worker() -> bool:
        barrier.wait(timeout=5)
        try:
            service.refresh(refresh_token=pair.refresh_token, client_id="native-1", now=NOW)
            return True
        except OAuthProtocolError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: worker(), range(2)))
    assert sorted(results) == [False, True]

    pair2 = _pair(service)
    new_epoch = stores.epochs.bump_epoch("restore", now=NOW)
    stores.revocations.revoke_all("restore", before_epoch=new_epoch)
    with pytest.raises(OAuthProtocolError):
        service.refresh(refresh_token=pair2.refresh_token, client_id="native-1", now=NOW)


def test_mixed_credentials_and_route_classes_403() -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    token = _token(keys)

    def verifier(presented: str) -> Any:
        try:
            return verify_mcp_access_token(
                keys,
                presented,
                issuer=ISSUER,
                allowed_scopes=STUDY_SCOPES,
                now=NOW,
            )
        except McpTokenError:
            return None

    config = AuthConfig(iss="testkit")
    rules = [
        *_default_route_rules(config),
        *mcp_oauth_route_rules(remote_enabled=True),
        {"match": "mount", "path": "/api/v1/mcp-server", "route_class": "machine"},
        {
            "match": "exact",
            "path": "/api/v1/mcp-server/descriptor",
            "route_class": "session",
        },
        {
            "match": "prefix",
            "path": "/api/v1/me/mcp-clients",
            "route_class": "management",
        },
    ]
    app = make_test_app(route_rules=rules, machine_verifier=verifier)

    @app.get("/api/v1/mcp-server")
    def machine_route() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/api/v1/mcp-server/descriptor")
    def descriptor_route() -> dict[str, bool]:
        return {"descriptor": True}

    @app.get("/api/v1/me/mcp-clients")
    def management_route() -> dict[str, bool]:
        return {"clients": True}

    @app.post("/api/v1/oauth/token")
    def public_route() -> dict[str, bool]:
        return {"public": True}

    with TestClient(app) as client:
        assert client.get("/api/v1/mcp-server").status_code == 401
        assert (
            client.get(
                "/api/v1/mcp-server", headers={"Authorization": f"Bearer {token}"}
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/v1/me/mcp-clients", headers={"Authorization": f"Bearer {token}"}
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/api/v1/mcp-server/descriptor",
                headers={"Authorization": f"Bearer {token}"},
            ).status_code
            == 403
        )
        assert client.post("/api/v1/oauth/token").status_code == 200

        registered = client.post(
            "/api/v1/auth/register",
            json={"email": "mix@example.com", "password": "correct-horse-battery"},
        )
        assert registered.status_code == 201
        assert client.get("/api/v1/mcp-server").status_code == 403
        assert (
            client.get(
                "/api/v1/mcp-server", headers={"Authorization": f"Bearer {token}"}
            ).status_code
            == 403
        )
        session_jwt = client.cookies.get(cookie_names(app.state.auth.config).access)
        assert session_jwt is not None
        client.cookies.clear()
        assert (
            client.get(
                "/api/v1/mcp-server",
                headers={"Authorization": f"Bearer {session_jwt}"},
            ).status_code
            == 403
        )
        # Public OAuth route ignores a session cookie: cookies are never authority.
        client.cookies.set(cookie_names(app.state.auth.config).access, session_jwt)
        assert client.post("/api/v1/oauth/token").status_code == 200
