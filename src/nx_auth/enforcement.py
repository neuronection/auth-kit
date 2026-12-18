from __future__ import annotations

from typing import TYPE_CHECKING, Any

from nx_auth.cookies import (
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
    header_map,
    validate_exchange_scope,
    validate_refresh_origin,
)
from nx_auth.tokens import TokenError, TokenKind, family_id_of, now_utc, verify_token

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


def _valid_refresh_cookie(kit: AuthKit, token: str | None) -> bool:
    if not token:
        return False
    try:
        claims = verify_token(kit.ring, kit.config, kind=TokenKind.REFRESH, token=token)
        family_id = family_id_of(claims)
    except (TokenError, ValueError):
        return False
    user = kit.users.get(str(claims["sub"]))
    if user is None or not user.is_active or user.token_version != int(claims["ver"]):
        return False
    family = kit.sessions.get(family_id)
    if family is None or family.user_id != user.id or family.revoked_at is not None:
        return False
    now = now_utc()
    return not (now >= family.absolute_expires_at or now >= family.expires_at)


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
                if path == "/api/v1/auth/desktop/exchange":
                    if (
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
                elif (
                    path == "/api/v1/shell/exchange"
                    and kit.config.identity_mode != "desktop"
                ):
                    await _respond_json(
                        send,
                        404,
                        "Not found",
                        extra_headers=[(b"cache-control", b"no-store")],
                    )
                    return True
                try:
                    validate_exchange_scope(scope)
                except BootstrapError as error:
                    await _respond_json(
                        send,
                        error.status,
                        error.detail,
                        extra_headers=[(b"cache-control", b"no-store")],
                    )
                    return True
                if path == "/api/v1/auth/desktop/exchange":
                    names = cookie_names(kit.config)
                    cookies = parse_cookies(headers.get("cookie"))
                    access = cookies.get(names.access) or cookies.get(
                        f"{kit.config.cookie_prefix}access"
                    )
                    refresh = cookies.get(names.refresh)
                    access_valid = (
                        authenticate_session(kit, access) is not None
                        if access
                        else False
                    )
                    refresh_valid = _valid_refresh_cookie(kit, refresh)
                    if access_valid or refresh_valid:
                        await _respond_json(
                            send,
                            403,
                            "Already authenticated",
                            extra_headers=[(b"cache-control", b"no-store")],
                        )
                        return True
                    if any(
                        name in cookies
                        for name in (
                            names.access,
                            f"{kit.config.cookie_prefix}access",
                            names.refresh,
                            names.csrf,
                        )
                    ):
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
            if headers.get("cookie"):
                await _respond_json(send, 403, "cookies not allowed on machine routes")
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
