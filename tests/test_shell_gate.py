"""Shell cookie gate (§11 / ADR-0088): boot-bound shell cookie on
session/management routes, exact bootstrap exemptions, and the
navigation-served content exemption.

Navigation requests (PDF iframes, ``<img>`` subresources) cannot carry the
shell cookie flow; a product may list those content routes as exempt. The
exemption skips the shell gate ONLY — session enforcement and route
ownership still apply (401 without a session; foreign ids 404 at the route).
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from nx_auth.cookies import cookie_names
from nx_auth.testing import issue_shell_code, make_test_app

LOOPBACK = "http://127.0.0.1:8090"


def _app(**kwargs: object) -> FastAPI:
    return make_test_app(
        # shared-device shape: `open` instances mount no self-signup
        # (§11.3), but these gate tests need a registerable user.
        auth_mode="authenticated",
        identity_mode="desktop",
        shell_secret="boot-secret",
        require_shell_secret=True,
        **kwargs,  # type: ignore[arg-type]
    )


def _client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url=LOOPBACK, client=("127.0.0.1", 50000))


def test_shell_gate_blocks_api_without_the_cookie() -> None:
    with _client(_app()) as client:
        assert client.get("/api/v1/auth/me").status_code == 403


def test_shell_gate_accepts_the_boot_cookie_from_exchange() -> None:
    app = _app()
    with _client(app) as client:
        armed = client.post(
            "/api/v1/shell/exchange",
            json={"code": issue_shell_code(app)},
            headers={"Origin": LOOPBACK},
        )
        assert armed.status_code == 200, armed.text
        # gate passed — the session check is what answers now
        assert client.get("/api/v1/auth/me").status_code == 401


def test_exempt_content_route_skips_shell_but_not_session() -> None:
    app = _app(shell_exempt_prefixes=("/api/v1/blobs",))
    with _client(app) as client:
        # navigation-shaped: no shell cookie AND no session → the session
        # check answers (401), not the shell gate (403)
        assert client.get("/api/v1/blobs/abc").status_code == 401
        # non-exempt session routes still die at the shell gate
        assert client.get("/api/v1/auth/me").status_code == 403


def test_exempt_content_route_reaches_the_router_with_a_session() -> None:
    app = _app(shell_exempt_prefixes=("/api/v1/blobs",))
    with _client(app) as client:
        created = client.post(
            "/api/v1/auth/register",
            json={"email": "nav@example.com", "password": "correct-horse-battery"},
            headers={"Origin": LOOPBACK},
        )
        assert created.status_code in (200, 201), created.text
        names = cookie_names(app.state.auth.config)
        # drop only the shell cookie: session stays valid
        client.cookies.delete(names.shell)
        # navigation-shaped request: reaches the router (this kit app has no
        # /api/v1/blobs route) without a shell cookie
        assert client.get("/api/v1/blobs/abc").status_code == 404
        # the shell gate still arms every non-exempt route
        assert client.get("/api/v1/auth/me").status_code == 403
