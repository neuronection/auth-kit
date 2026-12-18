"""MCP OAuth metadata (RFC 8414/9728), default-off and Host independence."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from nx_auth.mcp_oauth import (
    AUTHORIZATION_SERVER_PATH,
    JWKS_CACHE_CONTROL,
    JWKS_PATH,
    PROTECTED_RESOURCE_MCP_PATH,
    PROTECTED_RESOURCE_PATH,
    STUDY_SCOPES,
    AllowlistedClientRegistry,
    InMemoryOAuthStores,
    McpOAuthError,
    McpSigningKeys,
    OAuthClientRecord,
    OAuthService,
    StoreUnavailable,
    authorization_server_metadata,
    build_oauth_router,
    mcp_oauth_route_rules,
    metadata_cache_headers,
    mount_mcp_oauth,
    protected_resource_metadata,
    remote_enabled_from_env,
    resource_metadata_url,
    www_authenticate_header,
)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
ISSUER = "https://app.example.com"


def _service(
    monkeypatch: pytest.MonkeyPatch, *, dpop_required: bool = False
) -> tuple[OAuthService, InMemoryOAuthStores]:
    stores = InMemoryOAuthStores()
    stores.epochs.initialize(now=NOW)
    stores.clients.register(
        OAuthClientRecord(
            client_id="native-1",
            name="Native client",
            redirect_uris=("http://127.0.0.1:43210/callback",),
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
        clock=lambda: NOW,
    )
    monkeypatch.delenv("MCP_REMOTE_ENABLED", raising=False)
    return service, stores


def test_remote_disabled_by_default_and_only_true_values_enable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, _ = _service(monkeypatch)
    assert remote_enabled_from_env({}) is False
    assert remote_enabled_from_env({"MCP_REMOTE_ENABLED": "false"}) is False
    assert remote_enabled_from_env({"MCP_REMOTE_ENABLED": "0"}) is False
    assert remote_enabled_from_env({"MCP_REMOTE_ENABLED": "true"}) is True
    assert remote_enabled_from_env({"MCP_REMOTE_ENABLED": "YES"}) is True

    app = FastAPI()
    assert mount_mcp_oauth(app, service=service) is False
    with TestClient(app) as client:
        for path in (
            AUTHORIZATION_SERVER_PATH,
            PROTECTED_RESOURCE_PATH,
            PROTECTED_RESOURCE_MCP_PATH,
            JWKS_PATH,
            "/api/v1/oauth/token",
        ):
            assert client.get(path).status_code == 404

    monkeypatch.setenv("MCP_REMOTE_ENABLED", "false")
    app_disabled = FastAPI()
    assert mount_mcp_oauth(app_disabled, service=service) is False

    app_enabled = FastAPI()
    monkeypatch.setenv("MCP_REMOTE_ENABLED", "true")
    assert mount_mcp_oauth(app_enabled, service=service) is True


def test_direct_router_factory_is_fail_closed_and_checks_ready(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, stores = _service(monkeypatch)
    with pytest.raises(TypeError):
        build_oauth_router(service)  # type: ignore[call-arg]
    with pytest.raises(McpOAuthError) as info:
        build_oauth_router(service, remote_enabled=False)
    assert info.value.code == "remote_disabled"
    assert info.value.status == 404
    stores.epochs.available = False
    with pytest.raises(StoreUnavailable):
        build_oauth_router(service, remote_enabled=True)
    stores.epochs.available = True
    stores.revocations.available = False
    with pytest.raises(StoreUnavailable):
        build_oauth_router(service, remote_enabled=True)


def test_metadata_builders_require_remote_enabled() -> None:
    with pytest.raises(McpOAuthError) as server_error:
        authorization_server_metadata(ISSUER, scopes_supported=STUDY_SCOPES)
    assert server_error.value.code == "remote_disabled"
    with pytest.raises(McpOAuthError) as resource_error:
        protected_resource_metadata(ISSUER, scopes_supported=STUDY_SCOPES)
    assert resource_error.value.code == "remote_disabled"


def test_authorization_server_metadata_exact_and_no_dpop_or_dcr() -> None:
    metadata = authorization_server_metadata(
        ISSUER + "/",
        scopes_supported=STUDY_SCOPES,
        remote_enabled=True,
    )
    assert metadata["issuer"] == ISSUER
    assert metadata["authorization_endpoint"] == f"{ISSUER}/api/v1/oauth/authorize"
    assert metadata["token_endpoint"] == f"{ISSUER}/api/v1/oauth/token"
    assert metadata["revocation_endpoint"] == f"{ISSUER}/api/v1/oauth/revoke"
    assert (
        metadata["device_authorization_endpoint"] == f"{ISSUER}/api/v1/oauth/device_authorization"
    )
    assert metadata["jwks_uri"] == f"{ISSUER}/api/v1/oauth/jwks.json"
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert metadata["response_types_supported"] == ["code"]
    assert "authorization_code" in metadata["grant_types_supported"]
    assert "refresh_token" in metadata["grant_types_supported"]
    assert "urn:ietf:params:oauth:grant-type:device_code" in metadata["grant_types_supported"]
    assert metadata["token_endpoint_auth_methods_supported"] == ["none"]
    assert metadata["authorization_response_iss_parameter_supported"] is True
    assert "registration_endpoint" not in metadata
    assert "dpop_signing_alg_values_supported" not in metadata
    assert metadata["scopes_supported"] == list(STUDY_SCOPES)


def test_dpop_metadata_only_when_flag_enabled() -> None:
    default = authorization_server_metadata(ISSUER, remote_enabled=True)
    assert "dpop_signing_alg_values_supported" not in default
    enabled = authorization_server_metadata(ISSUER, remote_enabled=True, dpop_required=True)
    assert enabled["dpop_signing_alg_values_supported"] == ["ES256"]


def test_protected_resource_metadata_and_challenge() -> None:
    document = protected_resource_metadata(
        ISSUER + "/",
        scopes_supported=STUDY_SCOPES,
        remote_enabled=True,
    )
    assert document["resource"] == f"{ISSUER}/api/v1/mcp-server"
    assert document["authorization_servers"] == [ISSUER]
    assert document["bearer_methods_supported"] == ["header"]
    assert document["scopes_supported"] == list(STUDY_SCOPES)
    assert (
        resource_metadata_url(ISSUER)
        == f"{ISSUER}/.well-known/oauth-protected-resource/api/v1/mcp-server"
    )
    challenge = www_authenticate_header(ISSUER, scope=STUDY_SCOPES, error="invalid_token")
    assert challenge.startswith("Bearer ")
    assert f'resource_metadata="{resource_metadata_url(ISSUER)}"' in challenge
    assert 'scope="study.read study.stage study.propose"' in challenge
    assert 'error="invalid_token"' in challenge
    dpop_challenge = www_authenticate_header(ISSUER, scope="study.read", dpop_required=True)
    assert dpop_challenge.startswith('DPoP algs="ES256"')
    sanitized = www_authenticate_header(
        ISSUER,
        scope="study.read\r\nX-Injected: 1",
        error="invalid_token",
        error_description='bad"\\\r\nInjected\t\x01: yes',
    )
    for forbidden in ("\r", "\n", "\t", "\x01", "\\"):
        assert forbidden not in sanitized
    assert "X-Injected" in sanitized
    assert 'error_description="' in sanitized


def test_metadata_http_uses_configured_base_never_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, _ = _service(monkeypatch)
    app = FastAPI()
    assert mount_mcp_oauth(app, service=service, remote_enabled=True) is True
    with TestClient(app, base_url="http://evil.example") as client:
        server = client.get(AUTHORIZATION_SERVER_PATH, headers={"Host": "evil.example"})
        assert server.status_code == 200
        assert "evil.example" not in server.text
        assert server.json()["issuer"] == ISSUER
        assert server.headers["cache-control"] == metadata_cache_headers()["Cache-Control"]

        resource = client.get(PROTECTED_RESOURCE_MCP_PATH, headers={"Host": "127.0.0.1:9999"})
        assert resource.status_code == 200
        assert "127.0.0.1" not in resource.text
        assert resource.json()["resource"] == f"{ISSUER}/api/v1/mcp-server"
        assert resource.json() == client.get(PROTECTED_RESOURCE_PATH).json()

        jwks = client.get(JWKS_PATH, headers={"Host": "evil.example"})
        assert jwks.status_code == 200
        assert jwks.headers["cache-control"] == JWKS_CACHE_CONTROL
        assert jwks.headers["cache-control"] == "public, max-age=300"
        key = jwks.json()["keys"][0]
        assert set(key) == {"kty", "crv", "x", "y", "kid", "alg", "use"}
        assert "d" not in key


def test_route_rules_classify_oauth_public_and_consent_session() -> None:
    rules = mcp_oauth_route_rules(remote_enabled=True)
    by_path = {rule["path"]: rule for rule in rules}
    assert by_path["/api/v1/oauth/token"]["route_class"] == "public"
    assert by_path["/api/v1/oauth/authorize"]["route_class"] == "public"
    assert by_path["/api/v1/oauth/device_authorization"]["route_class"] == "public"
    assert by_path["/api/v1/oauth/revoke"]["route_class"] == "public"
    assert by_path["/api/v1/oauth/jwks.json"]["route_class"] == "public"
    assert by_path[PROTECTED_RESOURCE_MCP_PATH]["route_class"] == "public"
    assert by_path["/api/v1/oauth/consent"]["route_class"] == "session"
    assert mcp_oauth_route_rules() == ()
    assert mcp_oauth_route_rules(remote_enabled=False) == ()
    assert AllowlistedClientRegistry().dynamic_registration_enabled is False
    with pytest.raises(McpOAuthError):
        AllowlistedClientRegistry().register_dynamic(
            OAuthClientRecord(client_id="x", name="x", redirect_uris=(), scopes=())
        )
