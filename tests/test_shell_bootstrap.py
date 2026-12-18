"""Shell cookie gate + bootstrap exchange/refresh matrix (plan 258 T2.1)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from nx_auth.cookies import clear_all_cookies, cookie_names, set_shell_cookies
from nx_auth.headers import (
    HeaderPolicy,
    SecurityHeadersMiddleware,
    desktop_csp,
    web_csp,
)
from nx_auth.passwords import hash_password
from nx_auth.shell import ShellBootstrapStore
from nx_auth.testing import csrf_headers, issue_shell_code, make_test_app

pytestmark = pytest.mark.contract

LOOPBACK = "http://127.0.0.1:8090"
EMAIL = "shell@example.com"
PASSWORD = "correct-horse-battery"


def _desktop_app(**kwargs: Any) -> FastAPI:
    defaults: dict[str, Any] = {
        "auth_mode": "authenticated",
        "identity_mode": "desktop",
        "shell_secret": "boot-secret",
        "require_shell_secret": True,
    }
    defaults.update(kwargs)
    return make_test_app(**defaults)


def _loopback_client(app: FastAPI) -> TestClient:
    return TestClient(
        app,
        base_url=LOOPBACK,
        client=("127.0.0.1", 50000),
    )


def _json_post(
    client: TestClient, path: str, code: str | None = None, **headers: str
) -> Any:
    body = {"code": code} if code is not None else {}
    return client.post(path, json=body, headers=headers)


def _login_desktop(client: TestClient, **headers: str) -> Any:
    return client.post(
        "/api/v1/auth/register",
        json={"email": EMAIL, "password": PASSWORD},
        headers={"Origin": LOOPBACK, **headers},
    )


def test_shell_bootstrap_store_one_time_ttl_and_boot_bound() -> None:
    now = [0.0]
    store = ShellBootstrapStore(ttl_seconds=30.0, clock=lambda: now[0])
    code = store.issue_code()
    assert len(code) >= 32
    assert store.consume_code(code) is True
    assert store.consume_code(code) is False  # single-use
    expired = store.issue_code()
    now[0] = 30.1
    assert store.consume_code(expired) is False  # TTL
    assert store.validate_shell_cookie(store.shell_token_value) is True
    assert store.validate_marker_cookie(store.marker_token_value) is True
    old_shell = store.shell_token_value
    old_marker = store.marker_token_value
    old_code = store.issue_code()
    store.rotate_boot()
    assert store.validate_shell_cookie(old_shell) is False
    assert store.validate_marker_cookie(old_marker) is False
    assert store.consume_code(old_code) is False
    assert store.consume_code(None) is False


def test_shell_cookies_flags_and_strict_gate() -> None:
    app = _desktop_app()
    with _loopback_client(app) as client:
        # session route without shell cookie -> 403
        assert client.get("/api/v1/me/sessions").status_code == 403
        registered = _login_desktop(client)
        assert registered.status_code == 201, registered.text
        names = cookie_names(app.state.auth.config)
        lines = registered.headers.get_list("set-cookie")
        shell_line = next(line for line in lines if line.startswith(f"{names.shell}="))
        marker_line = next(
            line for line in lines if line.startswith(f"{names.desktop_csp}=")
        )
        for line in (shell_line, marker_line):
            assert "httponly" in line.lower()
            assert "samesite=strict" in line.lower()
            assert "path=/" in line.lower()
            assert "max-age" not in line.lower()
        # session route now passes the shell gate
        assert client.get("/api/v1/me/sessions").status_code == 200
        # stale shell cookie after restart/boot rotation is cleared:
        old_shell = client.cookies.get(names.shell)
        app.state.auth.shell_bootstrap.rotate_boot()
        client.cookies.set(names.shell, old_shell)
        refused = client.get("/api/v1/me/sessions")
        assert refused.status_code == 403
        clears = refused.headers.get_list("set-cookie")
        assert any(
            line.startswith(f"{names.shell}=") and "max-age=0" in line.lower()
            for line in clears
        )


def test_shell_cookie_secure_flag_when_tls() -> None:
    app = _desktop_app(cookie_secure=True)
    with _loopback_client(app) as client:
        response = _login_desktop(client)
        lines = response.headers.get_list("set-cookie")
        names = cookie_names(app.state.auth.config)
        assert any(
            line.startswith(f"{names.shell}=") and "Secure" in line for line in lines
        )
        assert any(
            line.startswith(f"{names.desktop_csp}=") and "Secure" in line
            for line in lines
        )


def test_exchange_loopback_same_origin_json_matrix() -> None:
    app = make_test_app(auth_mode="open", identity_mode="desktop")
    with _loopback_client(app) as client:
        # absent Origin non-browser loopback accepted
        client.cookies.clear()
        code = issue_shell_code(app)
        response = _json_post(client, "/api/v1/auth/desktop/exchange", code)
        assert response.status_code == 200, response.text
        # replay refused (after clearing the session cookie so the code is
        # the only proof being tested)
        client.cookies.clear()
        replay = _json_post(client, "/api/v1/auth/desktop/exchange", code)
        assert replay.status_code == 401
        # missing/wrong code
        client.cookies.clear()
        assert _json_post(client, "/api/v1/auth/desktop/exchange", "wrong").status_code == 401
        assert _json_post(client, "/api/v1/auth/desktop/exchange").status_code == 401
        # browser absent Origin rejected
        client.cookies.clear()
        browser_headers = {"Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"}
        response = _json_post(
            client,
            "/api/v1/auth/desktop/exchange",
            issue_shell_code(app),
            **browser_headers,
        )
        assert response.status_code == 403
        # lower-case encoded Origin shape same-origin accepted
        response = _json_post(
            client,
            "/api/v1/auth/desktop/exchange",
            issue_shell_code(app),
            Origin=LOOPBACK,
            **browser_headers,
        )
        assert response.status_code == 200
        # cross-origin / null / port mismatch / scheme mismatch / host mismatch
        for origin in (
            "https://evil.example",
            "null",
            "http://127.0.0.1:9999",
            "https://127.0.0.1:8090",
            "http://localhost:8090",
        ):
            client.cookies.clear()
            response = _json_post(
                client,
                "/api/v1/auth/desktop/exchange",
                issue_shell_code(app),
                Origin=origin,
                **browser_headers,
            )
            assert response.status_code == 403, origin
        # non-loopback Host / non-loopback peer / mismatched Host
        client.cookies.clear()
        denied = client.post(
            "/api/v1/auth/desktop/exchange",
            json={"code": issue_shell_code(app)},
            headers={"Host": "evil.example:8090", "Origin": LOOPBACK, **browser_headers},
        )
        assert denied.status_code == 403
        remote = TestClient(
            app, base_url=LOOPBACK, client=("203.0.113.9", 50000)
        ).post(
            "/api/v1/auth/desktop/exchange",
            json={"code": issue_shell_code(app)},
            headers={"Origin": LOOPBACK},
        )
        assert remote.status_code == 403
        # non-JSON content type -> 415
        client.cookies.clear()
        non_json = client.post(
            "/api/v1/auth/desktop/exchange",
            data="code=x",
            headers={"Content-Type": "text/plain", "Origin": LOOPBACK},
        )
        assert non_json.status_code == 415
        # query code refused
        client.cookies.clear()
        query = client.post(
            f"/api/v1/auth/desktop/exchange?code={issue_shell_code(app)}",
            json={"code": "x"},
            headers={"Origin": LOOPBACK},
        )
        assert query.status_code == 403
        # cross-site Sec-Fetch-Site refused
        client.cookies.clear()
        cross_site = _json_post(
            client,
            "/api/v1/auth/desktop/exchange",
            issue_shell_code(app),
            Origin=LOOPBACK,
            **{"Sec-Fetch-Site": "cross-site"},
        )
        assert cross_site.status_code == 403


def test_desktop_exchange_404_before_cookie_checks_and_open_403() -> None:
    # server/web -> 404 before any cookie check, even with valid cookies
    server_app = make_test_app(auth_mode="authenticated", identity_mode="server")
    with _loopback_client(server_app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": EMAIL, "password": PASSWORD},
        )
        assert reg.status_code == 201
        assert _json_post(client, "/api/v1/auth/desktop/exchange", "code").status_code == 404

    # authenticated desktop -> 404 before any cookie/credential/CSRF check
    auth_app = _desktop_app(auth_mode="authenticated")
    with _loopback_client(auth_app) as client:
        reg = _login_desktop(client)
        assert reg.status_code == 201
        assert _json_post(client, "/api/v1/auth/desktop/exchange", "code").status_code == 404

    # open desktop: valid session cookie -> 403, cookie untouched
    open_app = make_test_app(auth_mode="open", identity_mode="desktop")
    with _loopback_client(open_app) as client:
        first = _json_post(
            client, "/api/v1/auth/desktop/exchange", issue_shell_code(open_app)
        )
        assert first.status_code == 200
        access_before = client.cookies.get("nx_access")
        denied = _json_post(
            client, "/api/v1/auth/desktop/exchange", issue_shell_code(open_app)
        )
        assert denied.status_code == 403
        assert client.cookies.get("nx_access") == access_before
        # stale/invalid auth cookie ignored and cleared
        client.cookies.clear()
        client.cookies.set("nx_access", "stale-access")
        client.cookies.set("nx_refresh", "stale-refresh")
        stale = _json_post(
            client,
            "/api/v1/auth/desktop/exchange",
            issue_shell_code(open_app),
            Origin=LOOPBACK,
        )
        assert stale.status_code == 200, stale.text
        clears = stale.headers.get_list("set-cookie")
        assert any(
            line.startswith("nx_refresh=") and "max-age=0" in line.lower()
            for line in clears
        )

    # open desktop: valid refresh cookie -> 403, valid cookie untouched
    open_app2 = make_test_app(auth_mode="open", identity_mode="desktop")
    with _loopback_client(open_app2) as client:
        created = open_app2.state.auth.users.create(
            email=EMAIL, password_hash=hash_password(PASSWORD)
        )
        assert created.password_hash is not None
        login = client.post(
            "/api/v1/auth/login",
            json={"email": EMAIL, "password": PASSWORD},
        )
        assert login.status_code == 200, login.text
        refresh_before = client.cookies.get("nx_refresh")
        assert refresh_before
        denied_refresh = _json_post(
            client,
            "/api/v1/auth/desktop/exchange",
            issue_shell_code(open_app2),
            Origin=LOOPBACK,
        )
        assert denied_refresh.status_code == 403
        assert client.cookies.get("nx_refresh") == refresh_before


def test_shell_exchange_open_and_authenticated_rearm_never_mints_session() -> None:
    app = _desktop_app(auth_mode="open")
    with _loopback_client(app) as client:
        code = issue_shell_code(app)
        armed = _json_post(client, "/api/v1/shell/exchange", code, Origin=LOOPBACK)
        assert armed.status_code == 200, armed.text
        assert armed.headers["cache-control"] == "no-store"
        names = cookie_names(app.state.auth.config)
        assert client.cookies.get(names.shell)
        assert client.cookies.get(names.desktop_csp)
        assert client.cookies.get(names.access) is None
        assert client.cookies.get(names.refresh) is None
        # replay refused
        replay = _json_post(
            client, "/api/v1/shell/exchange", code, Origin=LOOPBACK
        )
        assert replay.status_code == 401

    # Authenticated desktop: session cookie without CSRF => 403; with CSRF => 200
    auth_app = _desktop_app(auth_mode="authenticated")
    with _loopback_client(auth_app) as client:
        reg = _login_desktop(client)
        assert reg.status_code == 201
        access_before = client.cookies.get("nx_access")
        no_csrf = _json_post(
            client, "/api/v1/shell/exchange", issue_shell_code(auth_app), Origin=LOOPBACK
        )
        assert no_csrf.status_code == 403
        ok = _json_post(
            client,
            "/api/v1/shell/exchange",
            issue_shell_code(auth_app),
            Origin=LOOPBACK,
            **csrf_headers(client),
        )
        assert ok.status_code == 200
        assert client.cookies.get("nx_access") == access_before
        assert client.cookies.get("nx_refresh")

    # Pre-login no-session code proof also arms in authenticated desktop
    with _loopback_client(auth_app) as client:
        reg = client.post(
            "/api/v1/auth/login",
            json={"email": EMAIL, "password": PASSWORD},
            headers={"Origin": LOOPBACK},
        )
        assert reg.status_code == 200
        client.cookies.clear()
        prelogin = _json_post(
            client, "/api/v1/shell/exchange", issue_shell_code(auth_app), Origin=LOOPBACK
        )
        assert prelogin.status_code == 200
        assert client.cookies.get("nx_access") is None


def test_login_refresh_arm_and_logout_clears_all_plus_cross_origin_reject() -> None:
    app = _desktop_app(auth_mode="authenticated")
    names_holder: dict[str, Any] = {}
    with _loopback_client(app) as client:
        reg = _login_desktop(client)
        assert reg.status_code == 201
        assert client.cookies.get("nx_shell")
        assert client.cookies.get("nx_desktop_csp")
        names_holder.update(cookie_names(app.state.auth.config).__dict__)
        # refresh arms/refreshes shell + marker as well (desktop loopback)
        rotated = client.post(
            "/api/v1/auth/refresh",
            headers={"Origin": LOOPBACK},
        )
        assert rotated.status_code == 200, rotated.text
        assert rotated.headers["cache-control"] == "no-store"
        assert client.cookies.get("nx_shell")
        # logout clears session + shell + marker
        out = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": LOOPBACK, **csrf_headers(client)},
        )
        assert out.status_code == 200
        cleared = out.headers.get_list("set-cookie")
        for name in ("nx_access", "nx_refresh", "nx_csrf", "nx_shell", "nx_desktop_csp"):
            assert any(
                line.startswith(f"{name}=") and "max-age=0" in line.lower()
                for line in cleared
            ), (name, cleared)

    # logout-all clears all too
    with _loopback_client(app) as client:
        login = client.post(
            "/api/v1/auth/login",
            json={"email": EMAIL, "password": PASSWORD},
            headers={"Origin": LOOPBACK},
        )
        assert login.status_code == 200
        out_all = client.post(
            "/api/v1/auth/logout-all",
            headers={"Origin": LOOPBACK, **csrf_headers(client)},
        )
        assert out_all.status_code == 200
        cleared = out_all.headers.get_list("set-cookie")
        assert any(
            line.startswith("nx_shell=") and "max-age=0" in line.lower()
            for line in cleared
        )
        assert any(
            line.startswith("nx_desktop_csp=") and "max-age=0" in line.lower()
            for line in cleared
        )

    # cross-origin login in desktop shell-attached mode -> 403, no session minted
    with _loopback_client(app) as client:
        denied = client.post(
            "/api/v1/auth/login",
            json={"email": EMAIL, "password": PASSWORD},
            headers={"Origin": "https://evil.example"},
        )
        assert denied.status_code == 403
        assert client.cookies.get("nx_access") is None


def test_refresh_configured_origin_carve_out_and_credential_rules() -> None:
    app = make_test_app(auth_mode="authenticated", public_origin="https://example.com/")
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register", json={"email": EMAIL, "password": PASSWORD}
        )
        assert reg.status_code == 201
        # configured non-loopback Origin accepted with refresh cookie
        ok = client.post(
            "/api/v1/auth/refresh",
            headers={"Origin": "https://example.com", "Content-Type": "text/plain"},
            content="not-json",
        )
        assert ok.status_code == 200, ok.text
        assert ok.headers["cache-control"] == "no-store"
        # default-port canonicalization
        ok_port = client.post(
            "/api/v1/auth/refresh", headers={"Origin": "https://example.com:443"}
        )
        assert ok_port.status_code == 200
        # cross-origin / null rejected
        assert (
            client.post(
                "/api/v1/auth/refresh", headers={"Origin": "https://evil.example"}
            ).status_code
            == 403
        )
        assert (
            client.post("/api/v1/auth/refresh", headers={"Origin": "null"}).status_code
            == 403
        )
        # browser absent Origin rejected
        assert client.post("/api/v1/auth/refresh").status_code == 403
        refresh_token = client.cookies.get("nx_refresh")
        access_token = client.cookies.get("nx_access")
        assert refresh_token and access_token
        # access/session cookie alone never refreshes/mints
        client.cookies.clear()
        client.cookies.set("nx_access", access_token)
        alone = client.post(
            "/api/v1/auth/refresh", headers={"Origin": "https://example.com"}
        )
        assert alone.status_code == 401
        assert client.cookies.get("nx_refresh") is None
        # bearer refresh token with absent Origin (non-browser) accepted
        client.cookies.clear()
        bearer_ok = client.post(
            "/api/v1/auth/refresh",
            headers={"Authorization": f"Bearer {refresh_token}"},
        )
        assert bearer_ok.status_code == 200

    # unconfigured server: loopback accepted; non-loopback fails closed
    loop_app = make_test_app(auth_mode="authenticated")
    with TestClient(loop_app, base_url=LOOPBACK, client=("127.0.0.1", 50000)) as client:
        reg = client.post(
            "/api/v1/auth/register", json={"email": EMAIL, "password": PASSWORD}
        )
        assert reg.status_code == 201
        ok = client.post("/api/v1/auth/refresh", headers={"Origin": LOOPBACK})
        assert ok.status_code == 200
    non_loop = make_test_app(auth_mode="authenticated")
    with TestClient(
        non_loop, base_url="http://192.0.2.10:8090", client=("192.0.2.10", 50000)
    ) as client:
        reg = client.post(
            "/api/v1/auth/register", json={"email": EMAIL, "password": PASSWORD}
        )
        assert reg.status_code == 201
        denied = client.post(
            "/api/v1/auth/refresh",
            headers={"Origin": "http://192.0.2.10:8090"},
        )
        assert denied.status_code == 403

    # desktop loopback refresh accepted; cross-origin/scheme mismatch rejected
    desktop_app = _desktop_app(auth_mode="authenticated")
    with _loopback_client(desktop_app) as client:
        reg = _login_desktop(client)
        assert reg.status_code == 201
        assert (
            client.post(
                "/api/v1/auth/refresh", headers={"Origin": LOOPBACK}
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/auth/refresh", headers={"Origin": "https://evil.example"}
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/auth/refresh",
                headers={"Origin": "https://127.0.0.1:8090"},
            ).status_code
            == 403
        )


def test_csp_marker_cookie_not_query_strict_and_stale() -> None:
    store = ShellBootstrapStore()
    policy = HeaderPolicy(desktop_csp=desktop_csp(), marker_cookie="nx_desktop_csp")
    app = SecurityHeadersMiddleware(
        _ok_app,
        policy=policy,
        desktop_marker=store.validate_marker_cookie,
    )

    def cookied(*, cookie: str | None, query: bytes = b"") -> str:
        headers = [("Cookie", cookie)] if cookie is not None else []
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "query_string": query,
            "headers": [(k.encode(), v.encode()) for k, v in headers],
            "client": ("127.0.0.1", 5),
            "server": ("test", 80),
        }
        messages: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b""}

        async def send(message: dict[str, Any]) -> None:
            messages.append(message)

        asyncio.run(app(scope, receive, send))
        start = next(m for m in messages if m["type"] == "http.response.start")
        value = dict(start["headers"])[b"content-security-policy"]
        assert isinstance(value, bytes)
        return value.decode()

    assert cookied(cookie=None, query=b"shell=whatever") == web_csp()
    assert cookied(cookie=f"nx_desktop_csp={store.marker_token_value}") == desktop_csp()
    assert (
        cookied(
            cookie=f"nx_desktop_csp={store.marker_token_value}",
            query=b"shell=not-the-cookie",
        )
        == desktop_csp()
    )
    old = store.marker_token_value
    store.rotate_boot()
    assert cookied(cookie=f"nx_desktop_csp={old}") == web_csp()
    assert cookied(cookie="nx_desktop_csp=") == web_csp()


async def _ok_app(scope: Any, receive: Any, send: Any) -> None:
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def test_system_browser_open_arm_flow_and_rejections() -> None:
    app = _desktop_app(auth_mode="open")

    @app.get("/")
    def spa_index() -> dict[str, str]:
        return {"spa": "ok"}

    headers = {
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
    }
    with _loopback_client(app) as client:
        landing = client.get("/", headers=headers)
        assert landing.status_code == 200
        assert landing.headers.get_list("set-cookie")
        assert any(line.startswith("nx_shell=") for line in landing.headers.get_list("set-cookie"))
        assert any(
            line.startswith("nx_desktop_csp=")
            for line in landing.headers.get_list("set-cookie")
        )
        # no session cookie was minted by navigation arming
        assert client.cookies.get("nx_access") is None
        # Then the SPA POSTs desktop/exchange with Origin + boot cookies
        exchanged = _json_post(
            client,
            "/api/v1/auth/desktop/exchange",
            issue_shell_code(app),
            Origin=LOOPBACK,
            **{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"},
        )
        assert exchanged.status_code == 200
        assert client.cookies.get("nx_access")
        # rejection shapes: cross-site / missing Sec-Fetch-Site / Origin present
        for bad_headers in (
            {**headers, "Sec-Fetch-Site": "cross-site"},
            {"Sec-Fetch-Mode": "navigate"},
            {"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Origin": LOOPBACK},
        ):
            with _loopback_client(app) as fresh:
                response = fresh.get("/", headers=bad_headers)
                names = cookie_names(app.state.auth.config)
                assert not any(
                    line.startswith(f"{names.shell}=")
                    for line in response.headers.get_list("set-cookie")
                )


def test_no_shell_header_or_query_bypass() -> None:
    app = _desktop_app(auth_mode="authenticated")
    with _loopback_client(app) as client:
        reg = _login_desktop(client)
        assert reg.status_code == 201
        names = cookie_names(app.state.auth.config)
        # X-Shell-Token is not a credential
        client.cookies.clear()
        client.cookies.set("nx_access", "not-a-token")
        response = client.get(
            "/api/v1/me/sessions", headers={"X-Shell-Token": "boot-secret"}
        )
        assert response.status_code == 403
        # query ?shell= never marks or passes
        assert client.get(f"/api/v1/me/sessions?shell={names.shell}").status_code == 403
    source = Path(__file__).resolve().parents[1] / "src" / "nx_auth"
    shell_source = (source / "shell.py").read_text(encoding="utf-8")
    assert "SHELL_HEADER" not in shell_source
    assert "x-shell-token" not in shell_source.lower()


def test_kernel_clear_all_cookies_helper_and_shell_set_helper() -> None:
    app = _desktop_app(auth_mode="authenticated")
    config = app.state.auth.config
    names = cookie_names(config)

    class _Response:
        def __init__(self) -> None:
            self.cookies: list[str] = []

        def set_cookie(self, name: str, value: str, **kwargs: Any) -> None:
            self.cookies.append(name)

        def delete_cookie(self, name: str, **kwargs: Any) -> None:
            self.cookies.append(f"del:{name}")

    response = _Response()
    set_shell_cookies(response, config, shell_token="s", marker_token="m")
    assert names.shell in response.cookies and names.desktop_csp in response.cookies
    clear_all_cookies(response, config)
    assert f"del:{names.shell}" in response.cookies
    assert f"del:{names.access}" in response.cookies


def test_mcp_clients_exchange_rejects_session_cookies_fail_closed() -> None:
    app = _desktop_app(auth_mode="authenticated")

    @app.post("/api/v1/me/mcp-clients/exchange")
    def mcp_exchange() -> dict[str, str]:
        return {"paired": "ok"}

    with _loopback_client(app) as client:
        registered = _login_desktop(client)
        assert registered.status_code == 201
        # access session cookie present, even with CSRF echo -> 403
        denied = client.post(
            "/api/v1/me/mcp-clients/exchange",
            json={"code": "any"},
            headers={
                "Origin": LOOPBACK,
                "X-CSRF-Token": client.cookies.get("nx_csrf", ""),
            },
        )
        assert denied.status_code == 403
        # access + no CSRF -> still 403
        assert (
            client.post(
                "/api/v1/me/mcp-clients/exchange",
                json={"code": "any"},
                headers={"Origin": LOOPBACK},
            ).status_code
            == 403
        )
        # refresh cookie alone also refused
        client.cookies.clear()
        client.cookies.set("nx_refresh", "stale-refresh")
        assert (
            client.post(
                "/api/v1/me/mcp-clients/exchange",
                json={"code": "any"},
                headers={"Origin": LOOPBACK},
            ).status_code
            == 403
        )
        # no-session code-proof branch reaches the product handler
        client.cookies.clear()
        allowed = client.post(
            "/api/v1/me/mcp-clients/exchange",
            json={"code": "any"},
            headers={"Origin": LOOPBACK},
        )
        assert allowed.status_code == 200, allowed.text


def test_shell_exchange_invalid_session_cookie_with_csrf_is_403() -> None:
    app = _desktop_app(auth_mode="open")
    with _loopback_client(app) as client:
        client.cookies.set("nx_access", "invalid-session")
        client.cookies.set("nx_csrf", "proof")
        denied = client.post(
            "/api/v1/shell/exchange",
            json={"code": issue_shell_code(app)},
            headers={"Origin": LOOPBACK, "X-CSRF-Token": "proof"},
        )
        assert denied.status_code == 403
        assert client.cookies.get("nx_access") == "invalid-session"


def test_shell_exchange_absent_in_shell_less_desktop_mode() -> None:
    app = make_test_app(auth_mode="open", identity_mode="desktop")
    with _loopback_client(app) as client:
        code = issue_shell_code(app)
        response = client.post(
            "/api/v1/shell/exchange",
            json={"code": code},
            headers={"Origin": LOOPBACK},
        )
        assert response.status_code == 404
        assert client.cookies.get("nx_shell") is None
        # the shell-less desktop exchange endpoint still works with the code
        exchanged = _json_post(
            client, "/api/v1/auth/desktop/exchange", code, Origin=LOOPBACK
        )
        assert exchanged.status_code == 200


def test_desktop_exchange_clears_stale_cookies_on_error_and_valid_plus_stale() -> None:
    open_app = make_test_app(auth_mode="open", identity_mode="desktop")
    with _loopback_client(open_app) as client:
        # stale cookie + cross-origin scope error still clears the stale jar
        client.cookies.set("nx_access", "stale-access")
        client.cookies.set("nx_refresh", "stale-refresh")
        denied = _json_post(
            client,
            "/api/v1/auth/desktop/exchange",
            "code",
            Origin="https://evil.example",
        )
        assert denied.status_code == 403
        cleared = denied.headers.get_list("set-cookie")
        assert any(
            line.startswith("nx_access=") and "max-age=0" in line.lower()
            for line in cleared
        )
        assert any(
            line.startswith("nx_refresh=") and "max-age=0" in line.lower()
            for line in cleared
        )
        # stale cookie + non-JSON content type (415) also clears
        client.cookies.clear()
        client.cookies.set("nx_access", "stale-access")
        non_json = client.post(
            "/api/v1/auth/desktop/exchange",
            data="x",
            headers={"Content-Type": "text/plain", "Origin": LOOPBACK},
        )
        assert non_json.status_code == 415
        assert any(
            line.startswith("nx_access=") and "max-age=0" in line.lower()
            for line in non_json.headers.get_list("set-cookie")
        )
        # valid access cookie + stale refresh cookie -> 403; stale cleared,
        # valid access cookie untouched
        client.cookies.clear()
        first = _json_post(
            client, "/api/v1/auth/desktop/exchange", issue_shell_code(open_app), Origin=LOOPBACK
        )
        assert first.status_code == 200
        access_before = client.cookies.get("nx_access")
        client.cookies.set("nx_refresh", "stale-refresh")
        valid_plus_stale = _json_post(
            client, "/api/v1/auth/desktop/exchange", issue_shell_code(open_app), Origin=LOOPBACK
        )
        assert valid_plus_stale.status_code == 403
        clears = valid_plus_stale.headers.get_list("set-cookie")
        assert any(
            line.startswith("nx_refresh=") and "max-age=0" in line.lower()
            for line in clears
        )
        assert not any(
            line.startswith("nx_access=") and "max-age=0" in line.lower()
            for line in clears
        )
        assert client.cookies.get("nx_access") == access_before


def test_desktop_csp_marker_bound_to_live_session_and_logout() -> None:
    app = _desktop_app(auth_mode="authenticated")

    @app.get("/doc")
    def doc() -> dict[str, str]:
        return {"doc": "ok"}

    app.add_middleware(
        SecurityHeadersMiddleware,
        policy=HeaderPolicy(desktop_csp=desktop_csp(), marker_cookie="nx_desktop_csp"),
        desktop_marker=app.state.auth.desktop_csp_marker_valid,
    )
    with _loopback_client(app) as client:
        registered = _login_desktop(client)
        assert registered.status_code == 201
        marker = client.cookies.get("nx_desktop_csp")
        assert marker
        assert client.get("/doc").headers["content-security-policy"] == desktop_csp()
        # logout clears and rotates the marker: a retained marker is strict web CSP
        out = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": LOOPBACK, **csrf_headers(client)},
        )
        assert out.status_code == 200
        client.cookies.clear()
        client.cookies.set("nx_desktop_csp", marker)
        assert client.get("/doc").headers["content-security-policy"] == web_csp()
        # session expiry (ver bump) invalidates the live-session binding too
        client.cookies.clear()
        login = client.post(
            "/api/v1/auth/login",
            json={"email": EMAIL, "password": PASSWORD},
            headers={"Origin": LOOPBACK},
        )
        assert login.status_code == 200
        live_marker = client.cookies.get("nx_desktop_csp")
        assert live_marker and live_marker != marker
        assert client.get("/doc").headers["content-security-policy"] == desktop_csp()
        user = app.state.auth.users.get_by_email(EMAIL)
        assert user is not None
        app.state.auth.users.bump_token_version(user.id)
        assert client.get("/doc").headers["content-security-policy"] == web_csp()
