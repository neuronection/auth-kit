from __future__ import annotations

from typing import TYPE_CHECKING, Any

from nx_auth.cookies import (
    auth_cookie_names,
    clear_present_session_cookie_headers,
    cookie_names,
    parse_cookies,
    session_cookie_names,
)
from nx_auth.deps import authenticate_session
from nx_auth.instance import can_accept_local_boot
from nx_auth.principal import Principal
from nx_auth.route_classes import (
    Classification,
    RouteClassError,
    RouteClassifier,
    validate_request_path,
)
from nx_auth.shell import (
    BootstrapError,
    exchange_cookie_state,
    header_map,
    header_values,
    validate_exchange_scope,
    validate_refresh_origin,
)

if TYPE_CHECKING:
    from nx_auth.install import AuthKit


async def _respond_json(
    send: Any,
    status: int,
    detail: str,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    import json

    body = json.dumps({"detail": detail}).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        *(extra_headers or []),
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def _bearer_token(headers: dict[str, str]) -> str | None:
    value = headers.get("authorization", "")
    if value[:7].lower() == "bearer " and value[7:].strip():
        return value[7:].strip()
    return None


def _unverified_kind(token: str) -> str | None:
    """Read an unverified JWT payload token_kind for fail-closed 403 shapes."""
    import base64
    import json

    parts = token.split(".")
    if len(parts) != 3:
        return None
    payload = parts[1]
    try:
        padded = payload + "=" * (-len(payload) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except Exception:
        return None
    if isinstance(decoded, dict) and isinstance(decoded.get("token_kind"), str):
        return str(decoded["token_kind"])
    return None


class RouteClassMiddleware:
    """Normalize/classify every request and enforce closed route-class rules.

    Outermost kit middleware (after product RequestId): normalization 400,
    mixed/conflict fail-closed, machine credential verification/cookie
    rejection, management device-token rejection, and the bootstrap
    ``exchange``/``refresh`` Origin/Host/JSON/cookie rules.
    """

    def __init__(self, app: Any, *, kit: AuthKit, classifier: RouteClassifier) -> None:
        self.app = app
        self.kit = kit
        self.classifier = classifier

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for duplicate_name in ("authorization", "cookie", "origin"):
            if len(header_values(scope, duplicate_name)) > 1:
                await _respond_json(
                    send,
                    400,
                    f"duplicate {duplicate_name.title()} header",
                )
                return
        raw_path = scope.get("raw_path")
        try:
            normalized = validate_request_path(scope.get("path", ""), raw_path)
            scope["path"] = normalized
            classification = self.classifier.classify(
                str(scope.get("method", "GET")), normalized
            )
        except RouteClassError as error:
            status = error.status
            if error.code == "mixed":
                status = 403
            elif error.code == "unclassified":
                status = 401
            elif error.code == "normalization":
                status = 400
            await _respond_json(send, status, error.detail)
            return

        state = scope.setdefault("state", {})
        state["nx_route_class"] = classification.route_class
        state["nx_route_bootstrap_kind"] = classification.bootstrap_kind
        state["nx_route_source"] = classification.source
        state["nx_route_shell_exempt"] = classification.shell_exempt
        state["nx_route_classification"] = classification

        refusal = await self._enforce(scope, classification, state, send)
        if refusal:
            return

        if classification.route_class == "bootstrap":
            async def send_no_store(message: Any) -> None:
                if message["type"] == "http.response.start":
                    names = {
                        key.decode("latin-1").lower()
                        for key, _ in message.get("headers", [])
                    }
                    headers = list(message.get("headers", []))
                    if "cache-control" not in names:
                        headers.append((b"cache-control", b"no-store"))
                    message["headers"] = headers
                await send(message)

            await self.app(scope, receive, send_no_store)
            return
        await self.app(scope, receive, send)

    async def _enforce(
        self,
        scope: Any,
        classification: Classification,
        state: dict[str, Any],
        send: Any,
    ) -> bool:
        kit = self.kit
        path: str = scope.get("path", "")
        headers = header_map(scope)
        route_class = classification.route_class

        if route_class == "bootstrap":
            if classification.bootstrap_kind == "exchange":
                desktop_exchange = path == "/api/v1/auth/desktop/exchange"
                shell_exchange = path == "/api/v1/shell/exchange"
                if desktop_exchange and (
                    kit.config.identity_mode != "desktop"
                    or not can_accept_local_boot(kit.state)
                ):
                    await _respond_json(
                        send,
                        404,
                        "Not found",
                        extra_headers=[(b"cache-control", b"no-store")],
                    )
                    return True
                if shell_exchange and (
                    kit.config.identity_mode != "desktop"
                    or not getattr(kit, "shell_attached", False)
                ):
                    await _respond_json(
                        send,
                        404,
                        "Not found",
                        extra_headers=[(b"cache-control", b"no-store")],
                    )
                    return True
                access_valid = False
                refresh_valid = False
                stale_names: set[str] = set()
                if desktop_exchange:
                    access_valid, refresh_valid, stale_names = exchange_cookie_state(
                        kit, headers.get("cookie")
                    )
                clear_headers = (
                    clear_present_session_cookie_headers(kit.config, stale_names)
                    if stale_names
                    else []
                )
                try:
                    validate_exchange_scope(scope)
                except BootstrapError as error:
                    await _respond_json(
                        send,
                        error.status,
                        error.detail,
                        extra_headers=[
                            (b"cache-control", b"no-store"),
                            *clear_headers,
                        ],
                    )
                    return True
                cookies = parse_cookies(headers.get("cookie"))
                if path == "/api/v1/me/mcp-clients/exchange":
                    session_names = session_cookie_names(kit.config)
                    if any(name in cookies for name in session_names):
                        await _respond_json(
                            send,
                            403,
                            "session cookies not allowed on pairing exchange",
                            extra_headers=[(b"cache-control", b"no-store")],
                        )
                        return True
                if shell_exchange and any(
                    name in cookies for name in session_cookie_names(kit.config)
                ):
                    state["nx_bootstrap_session_rearm"] = True
                if desktop_exchange:
                    if access_valid or refresh_valid:
                        await _respond_json(
                            send,
                            403,
                            "Already authenticated",
                            extra_headers=[
                                (b"cache-control", b"no-store"),
                                *clear_headers,
                            ],
                        )
                        return True
                    if stale_names:
                        state["nx_bootstrap_cookie_ignored"] = True
            elif classification.bootstrap_kind == "refresh":
                try:
                    validate_refresh_origin(scope, kit.config)
                except BootstrapError as error:
                    await _respond_json(
                        send,
                        error.status,
                        error.detail,
                        extra_headers=[(b"cache-control", b"no-store")],
                    )
                    return True
            return False

        if route_class == "machine":
            cookies = parse_cookies(headers.get("cookie"))
            if any(name in cookies for name in auth_cookie_names(kit.config)):
                await _respond_json(send, 403, "session cookies not allowed on machine routes")
                return True
            token = _bearer_token(headers)
            if token is None:
                await _respond_json(
                    send,
                    401,
                    "Machine credential required",
                    extra_headers=[(b"www-authenticate", b"Bearer")],
                )
                return True
            if authenticate_session(kit, token) is not None:
                await _respond_json(send, 403, "session token not allowed on machine routes")
                return True
            verifier = getattr(kit, "machine_verifier", None)
            verified: Any = None
            if verifier is not None:
                try:
                    try:
                        verified = verifier(scope, token)
                    except TypeError:
                        verified = verifier(token)
                except Exception:
                    verified = None
            if not verified:
                await _respond_json(
                    send,
                    401,
                    "Invalid machine credential",
                    extra_headers=[(b"www-authenticate", b"Bearer")],
                )
                return True
            state["nx_machine_verified"] = True
            state["nx_machine_principal"] = verified
            return False

        if route_class == "management":
            bearer = _bearer_token(headers)
            if bearer is not None:
                await _respond_json(send, 403, "browser session required")
                return True
            verifier = getattr(kit, "machine_verifier", None)
            if verifier is not None:
                # Any machine credential presented without a bearer is still
                # refused if a product verifier identifies it.
                verifier_token = headers.get("x-machine-credential") or ""
                if verifier_token:
                    try:
                        if verifier(scope, verifier_token):
                            await _respond_json(
                                send, 403, "device token not allowed on management routes"
                            )
                            return True
                    except Exception:
                        pass
            return False

        if route_class == "session":
            bearer = _bearer_token(headers)
            if bearer is not None:
                if _unverified_kind(bearer) == "mcp_access":
                    await _respond_json(send, 403, "device token not allowed on session routes")
                    return True
                if authenticate_session(kit, bearer) is None:
                    verifier = getattr(kit, "machine_verifier", None)
                    if verifier is not None:
                        try:
                            try:
                                matched = verifier(scope, bearer)
                            except TypeError:
                                matched = verifier(bearer)
                        except Exception:
                            matched = None
                        if matched:
                            await _respond_json(
                                send, 403, "device token not allowed on session routes"
                            )
                            return True
            return False
        return False


class SessionAuthMiddleware:
    """Per-request session enforcement (contract §4/§12).

    - the RouteClassMiddleware decides the class: only ``session`` and
      ``management`` routes require a session; ``public``/``machine``/
      ``bootstrap`` skip (bootstrap ``refresh`` reaches its handler which
      verifies only the refresh credential);
    - verifies the access cookie — or, cookie-less, an ``Authorization:
      Bearer`` session token (§9 "User client" class) — through the ONE
      verification path (`authenticate_session`);
    - unauthenticated ⇒ 401 JSON, no body leaks;
    - the verified `Principal` is stashed in scope state so endpoint
      dependencies reuse it instead of verifying twice.
    """

    def __init__(self, app: Any, *, kit: AuthKit, exempt_prefixes: tuple[str, ...]) -> None:
        self.app = app
        self.kit = kit
        self.exempt_prefixes = exempt_prefixes

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        state = scope.get("state") or {}
        route_class = state.get("nx_route_class")
        if route_class is not None:
            if route_class not in ("session", "management"):
                await self.app(scope, receive, send)
                return
        else:
            path: str = scope.get("path", "")
            if not path.startswith("/api/"):
                await self.app(scope, receive, send)
                return
            if any(path.startswith(prefix) for prefix in self.exempt_prefixes):
                await self.app(scope, receive, send)
                return
        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }
        cookies = parse_cookies(headers.get("cookie"))
        # Resolve by the *configured* access name (§10 — deps.py reads the
        # same way). A cookie under the other TLS mode's name is inert.
        token = cookies.get(cookie_names(self.kit.config).access)
        if token is None:
            authorization = headers.get("authorization", "")
            if authorization[:7].lower() == "bearer " and authorization[7:].strip():
                token = authorization[7:].strip()
        principal: Principal | None = (
            authenticate_session(self.kit, token) if token else None
        )
        if principal is None:
            body = b'{"detail":"Not authenticated"}'
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"www-authenticate", b'Bearer realm="api"'),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        scope_state = scope.setdefault("state", {})
        scope_state["nx_principal"] = principal
        await self.app(scope, receive, send)


__all__ = [
    "RouteClassMiddleware",
    "SessionAuthMiddleware",
    "session_cookie_names",
]
