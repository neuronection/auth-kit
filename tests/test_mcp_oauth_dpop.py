"""RFC 9449 DPoP decision layer: vectors, default-off, flag-enabled flows."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from joserfc import jwk, jws

from nx_auth.mcp_oauth import (
    DEVICE_AUTHORIZATION_PATH,
    DPOP_ALGORITHMS,
    STUDY_SCOPES,
    TOKEN_PATH,
    DPoPError,
    InMemoryOAuthStores,
    McpSigningKeys,
    McpTokenError,
    OAuthClientRecord,
    OAuthService,
    authorization_server_metadata,
    canonical_resource,
    create_dpop_proof,
    mount_mcp_oauth,
    normalize_htu,
    verify_dpop_proof,
    verify_mcp_access_token,
    www_authenticate_header,
)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
ISSUER = "https://app.example.com"
TOKEN_URL = f"{ISSUER}/api/v1/oauth/token"
RESOURCE_URL = canonical_resource(ISSUER)


def _b64url(value: dict[str, Any]) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _sign_raw_proof(
    key: Any,
    *,
    header: dict[str, Any],
    claims: dict[str, Any],
    algorithm: str = "ES256",
) -> str:
    public = {
        k: str(v) for k, v in key.as_dict(private=False).items() if k in ("kty", "crv", "x", "y")
    }
    full_header = {"alg": algorithm, "typ": "dpop+jwt", "jwk": public, **header}
    return str(jws.serialize_compact(full_header, json.dumps(claims), key, algorithms=[algorithm]))


def _service(
    *,
    dpop_required: bool = False,
    dpop_nonce: str | None = None,
) -> tuple[OAuthService, InMemoryOAuthStores, McpSigningKeys]:
    stores = InMemoryOAuthStores()
    stores.epochs.initialize(now=NOW)
    stores.clients.register(
        OAuthClientRecord(
            client_id="native-1",
            name="Native",
            redirect_uris=("http://127.0.0.1:43210/cb",),
            scopes=STUDY_SCOPES,
        )
    )
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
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
        dpop_required=dpop_required,
        dpop_nonce=dpop_nonce,
        clock=lambda: NOW,
    )
    return service, stores, keys


def test_dpop_proof_vectors_normalization_and_errors() -> None:
    key = jwk.generate_key("EC", "P-256")
    proof = create_dpop_proof(key, method="POST", url=TOKEN_URL, now=NOW, jti="jti-1")
    result = verify_dpop_proof(proof, method="POST", url=TOKEN_URL, now=NOW)
    assert result.algorithm == "ES256"
    assert result.jkt
    assert result.jkt == verify_dpop_proof(proof, method="POST", url=TOKEN_URL, now=NOW).jkt
    upper = create_dpop_proof(
        key,
        method="post",
        url="HTTPS://APP.EXAMPLE.COM:443/api/v1/oauth/token?x=1#frag",
        now=NOW,
        jti="jti-upper",
    )
    assert normalize_htu(TOKEN_URL) == "https://app.example.com/api/v1/oauth/token"
    assert verify_dpop_proof(upper, method="POST", url=TOKEN_URL, now=NOW).jkt == result.jkt

    with pytest.raises(DPoPError):
        verify_dpop_proof(proof, method="GET", url=TOKEN_URL, now=NOW)
    with pytest.raises(DPoPError):
        verify_dpop_proof(
            proof, method="POST", url="https://app.example.com/api/v1/oauth/other", now=NOW
        )
    with pytest.raises(DPoPError):
        verify_dpop_proof(proof, method="POST", url=TOKEN_URL, now=NOW + timedelta(seconds=301))
    with pytest.raises(DPoPError):
        verify_dpop_proof(proof, method="POST", url=TOKEN_URL, now=NOW - timedelta(seconds=301))

    claims = {"htm": "POST", "htu": TOKEN_URL, "iat": int(NOW.timestamp()), "jti": "x"}
    with pytest.raises(DPoPError):
        verify_dpop_proof(
            _sign_raw_proof(key, header={"typ": "JWT"}, claims=claims),
            method="POST",
            url=TOKEN_URL,
            now=NOW,
        )
    bad_key = jwk.generate_key("EC", "P-384")
    bad_alg = _sign_raw_proof(bad_key, header={}, claims=claims, algorithm="ES384")
    with pytest.raises(DPoPError):
        verify_dpop_proof(
            bad_alg,
            method="POST",
            url=TOKEN_URL,
            now=NOW,
            allowed_algorithms=("ES256",),
        )
    with pytest.raises(DPoPError):
        verify_dpop_proof(bad_alg, method="POST", url=TOKEN_URL, now=NOW)
    assert DPOP_ALGORITHMS == ("ES256",)
    hs_header = {
        "alg": "HS256",
        "typ": "dpop+jwt",
        "jwk": {"kty": "oct", "k": _b64url({"x": 1})},
    }
    hs_payload = _b64url(claims)
    with pytest.raises(DPoPError):
        verify_dpop_proof(
            f"{_b64url(hs_header)}.{hs_payload}.sig",
            method="POST",
            url=TOKEN_URL,
            now=NOW,
        )
    private = key.as_dict(private=True)
    private_jwk = {str(k): str(v) for k, v in private.items()}
    with pytest.raises(DPoPError):
        verify_dpop_proof(
            _sign_raw_proof(key, header={"jwk": private_jwk}, claims=claims),
            method="POST",
            url=TOKEN_URL,
            now=NOW,
        )
    tampered = proof[:-1] + ("a" if proof[-1] != "a" else "b")
    with pytest.raises(DPoPError):
        verify_dpop_proof(tampered, method="POST", url=TOKEN_URL, now=NOW)
    missing_jti = _sign_raw_proof(
        key,
        header={},
        claims={"htm": "POST", "htu": TOKEN_URL, "iat": int(NOW.timestamp())},
    )
    with pytest.raises(DPoPError):
        verify_dpop_proof(missing_jti, method="POST", url=TOKEN_URL, now=NOW)


def test_dpop_ath_nonce_and_replay() -> None:
    key = jwk.generate_key("EC", "P-256")
    access_token = "opaque-access-token"
    with pytest.raises(DPoPError):
        verify_dpop_proof(
            create_dpop_proof(key, method="POST", url=RESOURCE_URL, now=NOW),
            method="POST",
            url=RESOURCE_URL,
            access_token=access_token,
            now=NOW,
        )
    with pytest.raises(DPoPError):
        verify_dpop_proof(
            create_dpop_proof(
                key,
                method="POST",
                url=RESOURCE_URL,
                access_token="other-token",
                now=NOW,
            ),
            method="POST",
            url=RESOURCE_URL,
            access_token=access_token,
            now=NOW,
        )
    with_ath = create_dpop_proof(
        key, method="POST", url=RESOURCE_URL, access_token=access_token, now=NOW
    )
    assert verify_dpop_proof(
        with_ath,
        method="POST",
        url=RESOURCE_URL,
        access_token=access_token,
        now=NOW,
    ).jkt
    with pytest.raises(DPoPError):
        verify_dpop_proof(with_ath, method="POST", url=RESOURCE_URL, now=NOW)

    no_nonce = create_dpop_proof(key, method="POST", url=TOKEN_URL, now=NOW)
    with pytest.raises(DPoPError) as info:
        verify_dpop_proof(
            no_nonce,
            method="POST",
            url=TOKEN_URL,
            expected_nonce="n-2",
            now=NOW,
        )
    assert info.value.code == "use_dpop_nonce"
    assert info.value.headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
    with_nonce = create_dpop_proof(key, method="POST", url=TOKEN_URL, nonce="n-2", now=NOW)
    assert (
        verify_dpop_proof(
            with_nonce,
            method="POST",
            url=TOKEN_URL,
            expected_nonce="n-2",
            now=NOW,
        ).nonce
        == "n-2"
    )

    stores = InMemoryOAuthStores()
    proof = create_dpop_proof(key, method="POST", url=TOKEN_URL, now=NOW, jti="replay-1")
    assert verify_dpop_proof(
        proof, method="POST", url=TOKEN_URL, now=NOW, replay_store=stores.replay
    ).jkt
    with pytest.raises(DPoPError):
        verify_dpop_proof(proof, method="POST", url=TOKEN_URL, now=NOW, replay_store=stores.replay)


def test_default_off_metadata_and_bearer_flow() -> None:
    service, _, _keys = _service()
    metadata = service.authorization_server_metadata(remote_enabled=True)
    assert "dpop_signing_alg_values_supported" not in metadata
    assert (
        authorization_server_metadata(ISSUER, remote_enabled=True).get(
            "dpop_signing_alg_values_supported"
        )
        is None
    )
    assert www_authenticate_header(ISSUER, scope="study.read").startswith("Bearer ")
    app = FastAPI()
    assert mount_mcp_oauth(app, service=service, remote_enabled=True) is True
    with TestClient(app) as client:
        started = client.post(
            DEVICE_AUTHORIZATION_PATH,
            data={"client_id": "native-1", "scope": "study.read"},
        )
        body = started.json()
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
        token_body = token_response.json()
        assert token_body["token_type"] == "Bearer"
        verified = service.verify_access_token(token_body["access_token"], now=NOW, replay=True)
        assert verified.cnf_jkt is None


def test_dpop_flag_enabled_token_endpoint_and_resource_binding() -> None:
    service, stores, keys = _service(dpop_required=True)
    metadata = service.authorization_server_metadata(remote_enabled=True)
    assert metadata["dpop_signing_alg_values_supported"] == ["ES256"]
    assert metadata["dpop_signing_alg_values_supported"] == list(DPOP_ALGORITHMS)
    assert www_authenticate_header(ISSUER, scope="study.read", dpop_required=True).startswith(
        'DPoP algs="ES256"'
    )
    client_key = jwk.generate_key("EC", "P-256")
    app = FastAPI()
    assert mount_mcp_oauth(app, service=service, remote_enabled=True) is True
    with TestClient(app) as client:
        started = client.post(
            DEVICE_AUTHORIZATION_PATH,
            data={"client_id": "native-1", "scope": "study.read"},
        )
        device = started.json()
        service.decide_device_consent(
            device["user_code"], user_id="user-1", approve=True, binding_id="binding-1"
        )
        form = {
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "native-1",
            "device_code": device["device_code"],
        }
        missing = client.post(TOKEN_PATH, data=form)
        assert missing.status_code == 401
        assert missing.json()["error"] == "invalid_dpop_proof"
        assert missing.headers["cache-control"] == "no-store"
        assert "DPoP" in missing.headers["www-authenticate"]

        proof = create_dpop_proof(
            client_key, method="POST", url=TOKEN_URL, now=NOW, jti="token-proof-1"
        )
        issued = client.post(TOKEN_PATH, data=form, headers={"DPoP": proof})
        assert issued.status_code == 200, issued.text
        token_body = issued.json()
        assert token_body["token_type"] == "DPoP"
        decoded_claims = keys.decode_jwt(token_body["access_token"], now=NOW)
        assert isinstance(decoded_claims["cnf"], dict)
        assert decoded_claims["cnf"]["jkt"]
        with pytest.raises(McpTokenError):
            verify_mcp_access_token(
                keys,
                token_body["access_token"],
                issuer=ISSUER,
                allowed_scopes=STUDY_SCOPES,
                now=NOW,
                dpop_required=True,
            )
        resource_proof = create_dpop_proof(
            client_key,
            method="POST",
            url=RESOURCE_URL,
            access_token=token_body["access_token"],
            now=NOW,
            jti="resource-proof-1",
        )
        verified_with_proof = service.verify_access_token(
            token_body["access_token"],
            now=NOW,
            replay=True,
            dpop_proof=resource_proof,
            method="POST",
            url=RESOURCE_URL,
        )
        assert verified_with_proof.binding_id == "binding-1"
        wrong_key = jwk.generate_key("EC", "P-256")
        wrong_proof = create_dpop_proof(
            wrong_key,
            method="POST",
            url=RESOURCE_URL,
            access_token=token_body["access_token"],
            now=NOW,
            jti="resource-proof-2",
        )
        with pytest.raises(McpTokenError):
            service.verify_access_token(
                token_body["access_token"],
                now=NOW,
                replay=False,
                dpop_proof=wrong_proof,
                method="POST",
                url=RESOURCE_URL,
            )
        # Replaying the same token endpoint proof is rejected.
        replay_issue = client.post(TOKEN_PATH, data=form, headers={"DPoP": proof})
        assert replay_issue.status_code == 401

        # Resource proof replay is rejected even with access-token replay off.
        replay_proof = create_dpop_proof(
            client_key,
            method="POST",
            url=RESOURCE_URL,
            access_token=token_body["access_token"],
            now=NOW,
            jti="resource-replay-1",
        )
        assert (
            service.verify_access_token(
                token_body["access_token"],
                now=NOW,
                replay=False,
                dpop_proof=replay_proof,
                method="POST",
                url=RESOURCE_URL,
            ).binding_id
            == "binding-1"
        )
        with pytest.raises(DPoPError):
            service.verify_access_token(
                token_body["access_token"],
                now=NOW,
                replay=False,
                dpop_proof=replay_proof,
                method="POST",
                url=RESOURCE_URL,
            )

        # A refresh family bound to the client DPoP key rejects another key.
        wrong_refresh_proof = create_dpop_proof(
            wrong_key,
            method="POST",
            url=TOKEN_URL,
            now=NOW,
            jti="refresh-wrong-1",
        )
        wrong_refresh = client.post(
            TOKEN_PATH,
            data={
                "grant_type": "refresh_token",
                "client_id": "native-1",
                "refresh_token": token_body["refresh_token"],
            },
            headers={"DPoP": wrong_refresh_proof},
        )
        assert wrong_refresh.status_code == 400
        assert wrong_refresh.json()["error"] == "invalid_grant"

        refresh_proof = create_dpop_proof(
            client_key, method="POST", url=TOKEN_URL, now=NOW, jti="refresh-proof-1"
        )
        refreshed = client.post(
            TOKEN_PATH,
            data={
                "grant_type": "refresh_token",
                "client_id": "native-1",
                "refresh_token": token_body["refresh_token"],
            },
            headers={"DPoP": refresh_proof},
        )
        assert refreshed.status_code == 200, refreshed.text
        assert refreshed.json()["token_type"] == "DPoP"
        assert stores.refresh_families.list_for_user("user-1")

    # A bearer token is rejected when DPoP is required.
    from nx_auth.mcp_oauth import mint_mcp_access_token

    bearer, _ = mint_mcp_access_token(
        keys,
        issuer=ISSUER,
        subject="user-1",
        binding_id="binding-1",
        client_id="native-1",
        scope="study.read",
        allowed_scopes=STUDY_SCOPES,
        now=NOW,
    )
    with pytest.raises(McpTokenError):
        verify_mcp_access_token(
            keys,
            bearer,
            issuer=ISSUER,
            allowed_scopes=STUDY_SCOPES,
            now=NOW,
            dpop_required=True,
        )
