# Enforcement

## The single verification path

`nx_auth.deps.authenticate_session(kit, token) -> Principal | None` is
the one place identity is resolved. It verifies:

1. the token signature under the **session** key and its `token_kind`;
2. expiry (`iat`/`exp`);
3. the live user row exists and `is_active` (deactivated ⇒ 401
   everywhere — case 9);
4. `ver` matches the user's current `token_version` (global revocation);
5. instance-mode admissibility (`local-boot` only on `open` desktop,
   `demo` only on `demo_mode=true`).

`Principal` (`nx_auth.principal`) is the verified caller — `user_id`,
`email`, `full_name`, `is_admin`, `is_active`, `ver`. Endpoints must
trust it (or the request dependencies built on it) and never raw
headers/cookies.

## Middleware order and `RouteClassMiddleware`

`install()` registers (outermost → innermost):
`RequestIdMiddleware` (product) → `RouteClassMiddleware` →
`ShellGateMiddleware` → `CsrfMiddleware` → `SessionAuthMiddleware` →
product profile binding → router.

`nx_auth.route_classes` loads/validates the vendored canonical
`contracts/api-route-classes.json` (closed classes, precedence,
normalization flags, bootstrap kinds). `RouteClassMiddleware`:

1. rejects paths with encoded separators, raw/encoded backslashes, dot
   segments, duplicate slashes, control characters or NUL with **400**
   before any match (duplicate `Authorization`/`Cookie`/`Origin` headers
   are also 400), requires rule paths already normalized, and normalizes
   one trailing slash on non-root paths;
2. classifies exact > longest segment prefix > non-root mount >
   fail-closed `/api` catch-all; mixed/conflicting declarations fail
   boot; unclassified live routes fail closed; a root `/` SPA mount
   requires a `/api` session catch-all at boot and never matches
   `/api/*`;
3. stashes the class in scope state; `public`/`machine`/`bootstrap` skip
   session auth, only `session`/`management` require a session;
4. verifies machine credentials (`machine_verifier` seam) and rejects
   session/auth cookies/session JWTs on `machine` (401 when
   missing/invalid + `WWW-Authenticate`, 403 for session/auth cookies or
   mixed; boot shell/marker cookies are allowed), rejects device/machine
   Bearer and mixed credentials on `management` (403), and rejects
   device tokens on `session` (403);
5. enforces the `bootstrap` `exchange` loopback peer+Host, JSON body,
   same-origin loopback `Origin`/`Sec-Fetch-Site` rules and the
   `refresh` configured-public-origin carve-out, with `Cache-Control:
   no-store`.

## `SessionAuthMiddleware`

Mounted by `install()` for every request. For HTTP it:

1. enforces only `session`/`management` classes (legacy fallback:
   skips `auth_exempt_prefixes` when no class state is present);
2. reads the access cookie **by its configured name**
   (`cookie_names(config).access`) — a cookie under the other TLS
   mode's name is inert and never shadows the live session;
3. falls back to `Authorization: Bearer <session token>` for cookie-less
   clients (§9 "User client" class: CLI / scripts);
4. verifies through `authenticate_session` and stashes the
   `Principal` in scope state as `nx_principal` for endpoint
   dependencies;
5. answers **401** when neither credential is present/valid.

WebSocket handshakes cannot carry custom headers in browsers —
products authenticate the handshake from the session cookie (and check
`Origin`) in their `/ws` endpoint, reusing `authenticate_session`
exactly like the middleware.

## Request dependencies

```python
from nx_auth.deps import get_current_user, get_optional_principal, require_admin

@app.get("/api/v1/thing")
def thing(principal: Principal = Depends(get_current_user)): ...
```

| Dependency | Behavior |
|---|---|
| `get_current_user` | the `Principal` or 401 (with the right `WWW-Authenticate` flavor for Bearer callers) |
| `get_optional_principal` | `Principal | None` — for surfaces that personalize but admit anonymous callers |
| `require_admin` | `get_current_user` + `is_admin` or 403 |

Both read the scope-stashed principal when the middleware ran; they
fall back to their own resolution otherwise (e.g. in tests mounting the
router standalone).

## Cookie shell gate (§11)

In desktop shell-attached mode (`require_shell_secret=True` or a
configured `shell_secret`), `ShellGateMiddleware` requires the
boot-bound HttpOnly SameSite=Strict `<prefix>shell` cookie on
`session`/`management` routes; `public`/`bootstrap` routes skip and a
`machine` route bypasses only after its credential was verified.
Product-listed `shell_exempt_prefixes` (navigation-served content — PDF
iframes, `<img>`) skip the shell cookie only, never the session check.
The retired `?shell=` query and `X-Shell-Token` header are gone. See
[desktop-mode.md](desktop-mode.md).

## CSRF interplay

`CsrfMiddleware` gates non-safe cookie-authenticated requests with the
double-submit token on `session`/`management` routes. It deliberately
does **not** apply to cookie-less Bearer clients — they hold no ambient
credential, so there is nothing for CSRF to protect. The exact bootstrap
carve-outs are `POST /api/v1/auth/refresh` (always) and the exchange
routes only on their no-session one-time-code proof branch; an
authenticated session-cookie shell re-arm still requires the echo. Public
and machine routes skip CSRF. The middlewares are complementary: CSRF
guards *ambient* credentials (browsers), the session check guards *all*
session/management requests.

## Product-layer scoping (what the kit does NOT do)

- **Profile binding** (`X-Profile-Id`, guideline §15) is product policy
  layered on top of the `Principal` — the kit provisions the Default
  profile but products enforce per-route scoping (400 absent on server,
  403 foreign, exempt paths).
- **Resource ownership** must be enforced by products against the
  principal's user id/profiles — including **WebSocket topics**:
  subscribe requests must resolve to resources the caller owns,
  fail-closed (study's `/ws` is the reference implementation).
- **Id hygiene:** foreign ids should answer 404, not 403, when the
  resource type is user-visible (indistinguishable from missing).

## Multi-replica note

Lockout counters and rate-limit windows are per-process (reference
implementations). Behind replicas, put the `<P>_RATELIMIT_*`-style
knobs behind a shared store before scaling horizontally — until then,
treat per-instance limits as a per-replica budget (tracked gap S-P5).
