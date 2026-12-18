import asyncio
from typing import Any

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from nx_auth.deps import get_current_user
from nx_auth.principal import Principal
from nx_auth.route_classes import RouteClassError
from nx_auth.testing import forge_token, make_test_app, make_test_keyring
from nx_auth.tokens import AuthMode, TokenKind, mint_token

LOOPBACK = "http://127.0.0.1:8090"


def _route_rules() -> list[dict[str, object]]:
    return [
        {"match": "exact", "path": "/api/v1/mcp-server/descriptor", "route_class": "session"},
        {
            "match": "mount",
            "path": "/api/v1/mcp-server",
            "route_class": "machine",
            "static": False,
            "opaque": True,
        },
        {"match": "prefix", "path": "/api/v1/me/mcp-clients", "route_class": "management"},
        {
            "match": "exact",
            "path": "/api/v1/me/mcp-clients/exchange",
            "route_class": "bootstrap",
            "bootstrap_kind": "exchange",
        },
        {
            "match": "exact",
            "path": "/api/v1/shell/exchange",
            "route_class": "bootstrap",
            "bootstrap_kind": "exchange",
        },
        {
            "match": "exact",
            "path": "/api/v1/auth/refresh",
            "route_class": "bootstrap",
            "bootstrap_kind": "refresh",
        },
        {"match": "exact", "path": "/api/v1/auth/register", "route_class": "public"},
        {"match": "exact", "path": "/api/v1/auth/login", "route_class": "public"},
        {"match": "exact", "path": "/api/v1/auth/me", "route_class": "session"},
        {"match": "exact", "path": "/api/v1/health", "route_class": "public"},
        {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
        {"match": "mount", "path": "/", "route_class": "public", "static": True},
    ]


def _verifier(scope: object, token: str) -> object | None:
    return {"sub": "machine-binding"} if token == "machine-token" else None

EMAIL = "enforced@example.com"
PASSWORD = "correct-horse-battery"


def _login(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/register", json={"email": EMAIL, "password": PASSWORD}
    )
    assert response.status_code == 201


def test_api_requires_session_and_stashes_principal() -> None:
    app = make_test_app()

    @app.get("/api/v1/probe")
    def probe(principal: Principal = Depends(get_current_user)) -> dict[str, str]:
        return {"as": principal.email}

    with TestClient(app) as anonymous:
        assert anonymous.get("/api/v1/probe").status_code == 401
        _login(anonymous)
        allowed = anonymous.get("/api/v1/probe")
        assert allowed.status_code == 200
        assert allowed.json() == {"as": EMAIL}


def test_exempt_prefixes_stay_reachable() -> None:
    app = make_test_app()

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    with TestClient(app) as anonymous:
        # auth flows + health probe work without a session
        assert anonymous.get("/api/v1/health").status_code == 200
        login = anonymous.post(
            "/api/v1/auth/login", json={"email": "nobody@example.com", "password": PASSWORD}
        )
        assert login.status_code == 401  # reachable: generic credential error


def test_middleware_applies_instance_rules_to_cookies() -> None:
    # A local-boot cookie on an authenticated server instance is refused
    # by the *middleware* (401) before any endpoint runs.
    from nx_auth.testing import make_test_keyring
    from nx_auth.tokens import AuthMode, TokenKind, mint_token

    app = make_test_app(auth_mode="authenticated", identity_mode="desktop")
    token = mint_token(
        make_test_keyring(),
        app.state.auth.config,
        kind=TokenKind.SESSION,
        sub="x",
        ver=1,
        auth_mode=AuthMode.LOCAL_BOOT,
    )
    with TestClient(app) as client:
        refused = client.get(
            "/api/v1/auth/me", headers={"Cookie": f"nx_access={token}"}
        )
        assert refused.status_code == 401


def test_non_api_paths_unaffected() -> None:
    app = make_test_app()

    @app.get("/spa-thing")
    def spa() -> dict[str, str]:
        return {"ok": "yes"}

    with TestClient(app) as client:
        assert client.get("/spa-thing").status_code == 200


def test_access_cookie_resolved_by_configured_name() -> None:
    # Cookies ignore ports: a __Host-nx_access jar entry can only come
    # from a TLS-mode deployment of a family app on this host. It must
    # never shadow the nx_access session this server minted (§10).
    app = make_test_app()

    @app.get("/api/v1/probe")
    def probe(principal: Principal = Depends(get_current_user)) -> dict[str, str]:
        return {"as": principal.email}

    with TestClient(app) as client:
        _login(client)
        access = client.cookies["nx_access"]
    with TestClient(app) as anonymous:
        shadowed = anonymous.get(
            "/api/v1/probe",
            headers={
                "Cookie": f"__Host-nx_access=stale-foreign-cookie; nx_access={access}"
            },
        )
        assert shadowed.status_code == 200
        assert shadowed.json() == {"as": EMAIL}


def test_tls_mode_resolves_host_prefixed_cookie() -> None:
    app = make_test_app(cookie_secure=True)

    @app.get("/api/v1/probe")
    def probe(principal: Principal = Depends(get_current_user)) -> dict[str, str]:
        return {"as": principal.email}

    with TestClient(app) as client:
        _login(client)
        host_access = client.cookies["__Host-nx_access"]
    with TestClient(app) as anonymous:
        shadowed = anonymous.get(
            "/api/v1/probe",
            headers={
                "Cookie": f"nx_access=stale-foreign-cookie; __Host-nx_access={host_access}"
            },
        )
        assert shadowed.status_code == 200
        assert shadowed.json() == {"as": EMAIL}


def test_bearer_session_works_on_enforced_routes() -> None:
    """§9 "User client" class: a cookie-less CLI presents the session
    token as `Authorization: Bearer` and reaches enforced routes."""
    from nx_auth.testing import make_test_keyring
    from nx_auth.tokens import AuthMode, TokenKind, mint_token

    app = make_test_app()
    register = TestClient(app).post(
        "/api/v1/auth/register", json={"email": EMAIL, "password": PASSWORD}
    )
    assert register.status_code == 201
    user_id = str(register.json()["id"])

    @app.get("/api/v1/probe")
    def probe(principal: Principal = Depends(get_current_user)) -> dict[str, str]:
        return {"as": principal.user_id}

    token = mint_token(
        make_test_keyring(),
        app.state.auth.config,
        kind=TokenKind.SESSION,
        sub=user_id,
        ver=1,
        auth_mode=AuthMode.PASSWORD,
    )
    with TestClient(app) as client:
        allowed = client.get(
            "/api/v1/probe", headers={"Authorization": f"Bearer {token}"}
        )
        assert allowed.status_code == 200
        assert allowed.json() == {"as": user_id}
        # forged bearer is refused like any bad session
        forged = client.get(
            "/api/v1/probe", headers={"Authorization": "Bearer not-a-token"}
        )
        assert forged.status_code == 401


def test_middleware_order_is_route_class_shell_csrf_session() -> None:
    app = make_test_app(
        identity_mode="desktop",
        shell_secret="boot-secret",
        require_shell_secret=True,
        route_rules=_route_rules(),
    )
    names = [
        str(getattr(getattr(middleware, "cls", None), "__name__", middleware.cls))
        for middleware in app.user_middleware
    ]
    assert names.index("RouteClassMiddleware") < names.index("ShellGateMiddleware")
    assert names.index("ShellGateMiddleware") < names.index("CsrfMiddleware")
    assert names.index("CsrfMiddleware") < names.index("SessionAuthMiddleware")


def test_mixed_declarations_fail_boot() -> None:
    with pytest.raises(RouteClassError) as info:
        make_test_app(
            route_rules=[
                {"match": "prefix", "path": "/api/v1/me/mcp-clients", "route_class": "management"},
                {"match": "prefix", "path": "/api/v1/me/mcp-clients", "route_class": "public"},
            ]
        )
    assert info.value.code == "mixed"


def test_normalization_rejects_400_before_any_class_match() -> None:
    app = make_test_app(route_rules=_route_rules())
    with TestClient(app) as client:
        for bad in (
            "/api/v1/me//mcp-clients",
            "/api/v1/%2e%2e/admin/users",
            "/api/v1/%252e%252e/admin/users",
            "/api/v1/a%2fb",
        ):
            response = client.get(bad)
            assert response.status_code == 400, (bad, response.text)


def test_unclassified_route_fails_closed() -> None:
    app = make_test_app(
        route_rules=[{"match": "exact", "path": "/api/v1/instance/config", "route_class": "public"}]
    )
    with TestClient(app) as client:
        assert client.get("/api/v1/instance/config").status_code == 404
        assert client.get("/api/v1/instance/update-check").status_code == 401


def test_machine_and_management_credential_routes() -> None:
    app = make_test_app(
        identity_mode="desktop",
        shell_secret="boot-secret",
        require_shell_secret=True,
        route_rules=_route_rules(),
        machine_verifier=_verifier,
    )

    @app.get("/api/v1/mcp-server/ping")
    def machine_ping() -> dict[str, str]:
        return {"machine": "ok"}

    @app.get("/api/v1/mcp-server/descriptor")
    def descriptor(principal: Principal = Depends(get_current_user)) -> dict[str, str]:
        return {"as": principal.email}

    @app.get("/api/v1/me/mcp-clients")
    def clients(principal: Principal = Depends(get_current_user)) -> dict[str, str]:
        return {"as": principal.email}

    @app.get("/api/v1/health")
    def public_health() -> dict[str, str]:
        return {"ok": "1"}

    with TestClient(app, base_url=LOOPBACK, client=("127.0.0.1", 50000)) as client:
        # machine: missing -> 401 + WWW-Authenticate; valid bypasses shell gate
        missing = client.get("/api/v1/mcp-server/ping")
        assert missing.status_code == 401
        assert missing.headers.get("www-authenticate") == "Bearer"
        ok = client.get(
            "/api/v1/mcp-server/ping",
            headers={"Authorization": "Bearer machine-token"},
        )
        assert ok.status_code == 200
        assert ok.json() == {"machine": "ok"}
        # machine: auth/session cookies or mixed credentials are 403
        assert (
            client.get(
                "/api/v1/mcp-server/ping",
                headers={
                    "Authorization": "Bearer machine-token",
                    "Cookie": "nx_access=anything",
                },
            ).status_code
            == 403
        )
        # boot shell/marker cookies do NOT block a verified machine client
        desktop_cookies = client.get(
            "/api/v1/mcp-server/ping",
            headers={
                "Authorization": "Bearer machine-token",
                "Cookie": "nx_shell=boot; nx_desktop_csp=marker",
            },
        )
        assert desktop_cookies.status_code == 200
        # session JWT (browser session credential) on machine -> 403
        registered = client.post(
            "/api/v1/auth/register",
            json={"email": "machine@example.com", "password": "correct-horse-battery"},
            headers={"Origin": LOOPBACK},
        )
        assert registered.status_code == 201
        user_id = registered.json()["id"]
        session_jwt = mint_token(
            make_test_keyring(),
            app.state.auth.config,
            kind=TokenKind.SESSION,
            sub=user_id,
            ver=1,
            auth_mode=AuthMode.PASSWORD,
        )
        assert (
            client.get(
                "/api/v1/mcp-server/ping",
                headers={"Authorization": f"Bearer {session_jwt}"},
            ).status_code
            == 403
        )
        # session routes refuse a device token, including unverified mcp_access
        device_like = forge_token(
            make_test_keyring().session_key,
            {
                "iss": "testkit",
                "sub": user_id,
                "token_kind": "mcp_access",
                "iat": 1,
                "exp": 9999999999,
            },
        )
        assert (
            client.get(
                "/api/v1/mcp-server/descriptor",
                headers={"Authorization": f"Bearer {device_like}"},
            ).status_code
            == 403
        )
        # management: browser session only; bearer (even session) -> 403
        assert (
            client.get(
                "/api/v1/me/mcp-clients",
                headers={"Authorization": f"Bearer {session_jwt}"},
            ).status_code
            == 403
        )
        # cookie session + shell cookie reaches management and descriptor
        assert client.get("/api/v1/me/mcp-clients").status_code == 200
        assert client.get("/api/v1/mcp-server/descriptor").status_code == 200
        # public route works without session/shell and ignores cookies
        client.cookies.clear()
        assert client.get("/api/v1/health").status_code == 200


def test_machine_route_without_verifier_fails_closed_401() -> None:
    app = make_test_app(route_rules=_route_rules())

    @app.get("/api/v1/mcp-server/ping")
    def machine_ping() -> dict[str, str]:
        return {"machine": "ok"}

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/mcp-server/ping",
            headers={"Authorization": "Bearer anything"},
        )
        assert response.status_code == 401
        assert response.headers.get("www-authenticate") == "Bearer"


def test_route_rules_validation_rejects_bootstrap_kind_errors() -> None:
    with pytest.raises(RouteClassError):
        make_test_app(
            route_rules=[
                {
                    "match": "exact",
                    "path": "/api/v1/auth/refresh",
                    "route_class": "bootstrap",
                }
            ]
        )


def test_root_mount_without_catch_all_fails_boot_and_with_catchall_api_is_session() -> None:
    with pytest.raises(RouteClassError) as info:
        make_test_app(
            route_rules=[
                {"match": "mount", "path": "/", "route_class": "public", "static": True}
            ]
        )
    assert info.value.code == "invalid_root_mount"
    app = make_test_app(
        route_rules=[
            {"match": "mount", "path": "/", "route_class": "public", "static": True},
            {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
        ]
    )

    @app.get("/unlisted-spa")
    def spa_asset() -> dict[str, str]:
        return {"spa": "ok"}

    with TestClient(app) as client:
        assert client.get("/unlisted-spa").status_code == 200
        # unlisted /api path is the fail-closed session class -> 401, never public
        assert client.get("/api/v1/anything").status_code == 401


def test_duplicate_security_headers_fail_closed_400() -> None:
    app = make_test_app(route_rules=_route_rules())

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"ok": "1"}

    def _status(headers: list[tuple[bytes, bytes]]) -> int:
        scope: Any = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/api/v1/health",
            "raw_path": b"/api/v1/health",
            "query_string": b"",
            "headers": [(b"host", b"testserver"), *headers],
            "client": ("127.0.0.1", 50000),
            "server": ("testserver", 80),
        }
        messages: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b""}

        async def send(message: Any) -> None:
            messages.append(message)

        asyncio.run(app(scope, receive, send))
        start: Any = next(m for m in messages if m["type"] == "http.response.start")
        return int(start["status"])

    for name in (b"authorization", b"cookie", b"origin"):
        assert (
            _status(
                [
                    (name, b"first"),
                    (name, b"second"),
                ]
            )
            == 400
        ), name
    assert _status([]) == 200


def test_live_http_mixed_classification_returns_403(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = make_test_app(route_rules=_route_rules())

    def _mixed(method: str, path: str) -> Any:
        raise RouteClassError("mixed", detail=f"mixed route class for {path}")

    monkeypatch.setattr(app.state.route_classifier, "classify", _mixed)
    with TestClient(app) as client:
        response = client.get("/api/v1/health")
        assert response.status_code == 403
        assert response.json()["detail"].startswith("mixed route class")
