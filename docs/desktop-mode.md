# Desktop Identity Mode

DIM is the family's zero-setup desktop login: the shipped pywebview
shell boots the local app with **no login page**, while every
server-shaped deployment keeps full authentication.  The shell
mechanism is cookie-based (ADR-0088): `?shell=` query secrets and the
legacy shell header are retired.

## The two halves

1. **Entry declaration** — the desktop entrypoint sets
   `AuthConfig(identity_mode="desktop")` (or `SA_IDENTITY_MODE=desktop`).
   Only then does `install()` mount
   `POST /api/v1/auth/desktop/exchange`; server entrypoints never route
   it (404).
2. **Cookie shell gate (§11)** — `ShellBootstrapStore` holds process-memory
   one-time codes (high entropy, single-use, ~30 s TTL, boot-bound) and
   boot-bound shell + desktop-CSP-marker cookie values. `ShellGateMiddleware`
   requires the boot-bound `<prefix>shell` cookie on `session`/`management`
   routes when `require_shell_secret=True` or a `shell_secret` is configured
   (desktop shell-attached mode). `public`/`bootstrap` routes skip; a
   `machine` route bypasses only after RouteClass verified its credential.

   The cookies are HttpOnly, SameSite=Strict, Secure when TLS/configured,
   path `/`, and never persistent-unbound. `generate_shell_secret()`
   remains only as a server-side per-boot helper and is never sent to a
   client. The one-time code is exposed only through `js_api`
   (`kit.issue_shell_code()` / `kit.shell_bootstrap.issue_code()`) or the
   exact exchange endpoints — never URL, storage or logs.

   Navigation-served content routes (PDF iframes, `<img>`) may be listed
   as exempt; the exemption skips the shell cookie ONLY — session
   enforcement and route ownership still apply (401 without a session;
   foreign ids 404 at the route):

   ```python
   install(..., shell_secret=secret, shell_exempt_prefixes=("/api/v1/blobs",))
   ```

## Route classes and runtime order

`nx_auth.route_classes` loads and validates the vendored canonical
`contracts/api-route-classes.json` (classes, precedence, normalization,
bootstrap kinds; no Python duplicates). Products declare
`AuthConfig.route_rules` (or `install(..., route_rules=…)`) against the
closed `session | machine | management | public | bootstrap` vocabulary.
Precedence is exact > longest segment prefix > non-root mount >
fail-closed `/api` catch-all; malformed/mixed declarations fail boot.
A root `/` SPA mount requires a fail-closed `/api` catch-all (boot fails
without it) and never absorbs `/api/*` paths; rule paths must already be
normalized (a trailing slash/dot segment/backslash is rejected, not
silently rewritten). The extraction wildcard method `*` is accepted;
`CONNECT` is not a known method (405).

Runtime order (outermost → innermost):
`RequestIdMiddleware` (product) → `RouteClassMiddleware` → `ShellGateMiddleware`
→ `CsrfMiddleware` → `SessionAuthMiddleware` → product profile binding →
router.

- Paths with encoded separators, raw/encoded backslashes, dot segments,
  duplicate slashes, control characters or NUL are rejected **400**
  before any class match; one trailing slash on non-root paths is
  normalized. Duplicate `Authorization`/`Cookie`/`Origin` headers are
  rejected **400**. Rule paths are validated as already-normalized.
- A `public` root `/` SPA mount requires a `/api` session catch-all
  (otherwise boot fails) and never matches `/api/*` paths itself; an
  unmatched `/api` path is unclassified ⇒ fail-closed 401.
- `machine` routes require a verified scoped machine credential (product
  `machine_verifier` seam), reject session/auth cookies or session
  JWT/mixed credentials with **403** (boot-bound shell/marker cookies of
  a shell-attached desktop client are allowed), and answer 401 +
  `WWW-Authenticate` when missing/invalid.
- `management` routes are browser-session-only; device/machine Bearer
  credentials and mixed credentials answer **403**.
- `session` routes reject device/machine tokens with **403**.

## The bootstrap exchanges

All three exact exchange routes
(`/api/v1/auth/desktop/exchange`, `/api/v1/shell/exchange`,
`/api/v1/me/mcp-clients/exchange`) are `bootstrap` with
`bootstrap_kind: exchange`: POST JSON `{code}` body only, loopback TCP
peer **and** loopback `Host`, exact same-origin loopback `Origin` (absent
only for non-browser loopback tests/harness; cross-origin/`null`/
mismatched Host/port/scheme ⇒ 403), non-JSON ⇒ 415, query parameters
refused, cross-site `Sec-Fetch-Site` refused, rate-limited and
`Cache-Control: no-store`. Cookies are never session authority.

`POST /api/v1/auth/desktop/exchange` check precedence:

1. `identity_mode` not desktop or `can_accept_local_boot(state)` false
   (server/web or authenticated desktop) ⇒ **404 before any
   cookie/credential/CSRF check**, even with a valid session/refresh
   cookie or a valid code;
2. open desktop with a currently valid session or refresh cookie ⇒
   **403** (no session minted; valid auth cookies untouched);
3. stale/invalid auth cookies are cleared/ignored;
4. the one-time code is consumed (wrong/expired/replayed ⇒ 401);
5. success mints the implicit **owner** `local-boot` session
   (`kit.provision_owner()`, no refresh family) and sets session +
   shell + CSP marker cookies atomically.

`POST /api/v1/shell/exchange` (desktop shell-attached only; 404 when
shell-less) arms/refreshes **only** shell + CSP marker cookies and never
mints, changes or clears a session. Open desktop accepts the code proof
without a session; any request presenting a session cookie must prove a
valid session **and** matching `X-CSRF-Token` echo (CSRF-exempt only on
the no-session code-proof branch). It also arms pre-login in
authenticated desktop. `/api/v1/me/mcp-clients/exchange` rejects any
session/auth cookie fail-closed (403); the no-session code-proof branch
reaches the product handler.

### Authenticated desktop arming and the system-browser open flow

Login/register/demo/refresh responses in desktop shell-attached mode
arm/refresh shell + marker alongside session cookies only for a verified
loopback same-origin request (or absent Origin non-browser); cross-origin
requests are rejected 403. The marker rotates per session issuance/refresh
and logout/logout-all; pass `app.state.auth.desktop_csp_marker_valid` as
`SecurityHeadersMiddleware`'s `desktop_marker` predicate so a retained
marker from a logged-out/expired session yields the strict web CSP.
Logout/logout-all clear session + shell + marker. A new process/boot
invalidates old codes and cookie values; stale shell/marker cookies are
cleared on the next response and a stale/missing CSP marker keeps the
strict web CSP.

System-browser open flow: a direct top-level loopback navigation
(`GET /`, `Sec-Fetch-Site: none`, `Sec-Fetch-Mode: navigate`, no Origin,
bare path, loopback peer + Host, open desktop, no existing auth cookie, shell-attached)
sets only boot-bound shell/marker cookies; the SPA's same-origin POST to
`/api/v1/auth/desktop/exchange` then carries `Origin` plus those cookies
and mints the session. If safe non-URL arming cannot be proven the
browser stays on normal login and only pywebview exchange is used.

## Refresh carve-out (`bootstrap_kind: refresh`)

`POST /api/v1/auth/refresh` is exact `bootstrap` (`refresh`):

- only the scoped refresh cookie (`Path=/api/v1/auth`, HttpOnly, Lax) or
  `Authorization: Bearer` refresh token is authority; access/session
  cookies are ignored; any body is ignored (empty/non-JSON accepted);
- a present `Origin` must exactly match the configured `AuthConfig.public_origin`
  in server/web mode (`scheme://host[:port]` normalized, default ports
  canonicalized; never derived from `Host`); an unconfigured server/web
  instance accepts only a loopback listener origin, and desktop/local
  accepts the loopback listener origin; cross-origin/`null` ⇒ 403;
- absent `Origin` is accepted only for non-browser Bearer clients/tests;
- it is not loopback-peer/Host-bound in server/web; CSRF-exempt on the
  exact path only; `Cache-Control: no-store`; rotation reuse revokes the
  family (423).

## Shell-less desktop dev

Development runs the backend under plain uvicorn + a vite dev server,
with no pywebview shell to hold a code. In that shape:

- `shell_secret`/`require_shell_secret` are **not** configured ⇒ the §11
  shell cookie gate is *disarmed*;
- the exchange still requires a one-time code and loopback peer/Host;
- the instance is expected to be `auth_mode=open`, so the dev SPA can
  boot into the implicit owner with no accounts;
- a local profile stamped `authenticated` by older runs keeps it
  (init-only!) — `./scripts/run-dev.sh --reset` re-initializes open.

### The loopback rule is the security boundary

With the gate disarmed, the only thing between a caller and an owner
session is the loopback/exchange rules. **Never bind the shell-less dev
server to a routable interface**: the exchange will still refuse remote
callers (403), but the rest of the unauthenticated dev surface would be
network-visible. SSH port-forwards are supported — the peer is loopback
from the server's perspective.

### Testing both states

The contract requires both gate states to be tested (see
[testing.md](testing.md)):

- shell-attached: shell cookie ⇒ session route reaches the 401/200 check;
  missing/stale shell cookie ⇒ 403; wrong/expired/replayed code ⇒ 401;
- shell-less: loopback + code ⇒ 200 (implicit owner); non-loopback ⇒ 403;
- any state: `auth_mode=authenticated` desktop exchange ⇒ 404 before
  cookie checks; server identity ⇒ 404.

`TestClient(app, base_url="http://127.0.0.1:8090", client=("127.0.0.1", 50000))`
simulates a loopback caller; `client=("203.0.113.9", 50000)` a remote one.

## Android / machine bridges

DIM is unrelated to the product-side machine credentials (HMAC
`X-Api-Signature` bridges, SMART `api` tokens, native-device/MCP
bindings). Those ride `machine` route classes and the `machine_verifier`
seam; they remain the product's surface and are unaffected by DIM
lifecycle.
