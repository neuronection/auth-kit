# Security notes

## Passwords

- Policy check (`nx_auth.passwords.check_policy`): minimum length
  (default 10, `AuthConfig.password_min_length`) and a **72-byte**
  input cap (bcrypt's limit), enforced as UTF-8 bytes — violations
  raise `PasswordPolicyError` ⇒ **422**. Enforced at register, password
  change, and admin reset.
- Hashing: bcrypt, ≥12 rounds (`hash_password`).
- Verification: `verify_password_or_dummy` compares against a
  precomputed dummy hash when the user does not exist — login timing
  does not reveal whether an email exists (case 10). Error text is
  uniformly `Invalid email or password`.

## Lockout

`nx_auth.lockout` counts consecutive failures per account
(`failed_login_attempts`, `locked_until`):

- `lockout_threshold` failures (default 5) inside the window ⇒ locked
  for `lockout_minutes` (default 15) ⇒ login answers **423**;
- a successful login resets the counter; locked-out attempts do not
  extend the lock silently (state is explicit in the user row);
- `ensure_aware` normalizes naive SQLite datetimes on read (offset
  comparisons crash otherwise).

## Rate limits

`nx_auth.ratelimit.RateLimiter` — fixed windows on auth flows:

| Bucket | Default | Config |
|---|---|---|
| per client IP | 10/min | `auth_rate_per_minute` |
| per email (account) | 30/min | `auth_email_rate_per_minute` |

`client_ip(...)` honors `trusted_proxy_count` hops of
`X-Forwarded-For` — set it to the number of proxies you actually run
(0 = socket address). Trusting more hops than you run lets callers
spoof their IP and evade the limits.

**Known limitation:** counters are in-process. Behind multiple replicas
the effective budget multiplies per replica — a shared limit store is a
tracked gap (S-P5) before scaling out.

## Rate limits — the general family limiter

`nx_auth.ratelimit` also provides the **general-purpose limiter** every
product mounts for its HTTP surface (opt-in — never wired into
`install()`):

- **Frozen bucket set**: `AUTH`, `AUTH_EMAIL`, `AI`, `MCP`, `DEFAULT`
  (`BUCKETS`; `normalize_bucket` refuses anything else — the vocabulary
  lives only here).
- **Counter backends** (`Counter` protocol, `incr(key, window) -> count`):
  `InMemoryCounter` (default — true sliding window, single-process;
  correct for career/study self-host + desktop) and `RedisCounter`
  (optional `redis` extra — INCR+EXPIRE fixed windows shared by every
  uvicorn/Celery worker; **degrades open**: a Redis outage logs and the
  request proceeds — the limiter is never the outage). `RateLimitPolicy`
  degrades open on *any* counter failure.
- **Mounting**: `mount_rate_limit(app, policy=…, bucket_for=…)` adds
  `RateLimitMiddleware` (per-IP, product's route→bucket table) and the
  policy the `rate_limit(bucket, *, prefix, default, key)` FastAPI
  dependency reads (`default` = the route's own ceiling when the policy
  carries none — health's pre-§16 semantics; `key` selects a keyed
  identity: per-user, per-integration).
- **Ceilings** resolve **per request** through the policy's `ceiling`
  callable — products back it with their `Settings` so the §16 knobs
  (`<P>_RATELIMIT_{ENABLED,AUTH,AUTH_EMAIL,AI,MCP,DEFAULT}`) route from
  `.env` and OS env identically (the family knob machinery). `0`
  disables a bucket; `None` ⇒ route default.
- **Client identity**: `client_ip` (rightmost `trusted_proxy_count`
  hops of `X-Forwarded-For`) — see above.

Contract cases 19 + 22 in `testing.CONTRACT_CASES` pin this surface;
`tests/test_ratelimit_general.py` proves them kit-side.

## Security headers

`nx_auth.headers.SecurityHeadersMiddleware` + `HeaderPolicy` — one
middleware, per-product policy (`HeaderPolicy(web_csp=…,
desktop_csp=…, marker_cookie="nx_desktop_csp", frame_overridable=True,
hsts_behind_proxy=False, extra=…)`):

- family baseline on every response: `nosniff`,
  `X-Frame-Options: DENY` (overridable per route when
  `frame_overridable` — health's PDF-preview relaxation),
  `Referrer-Policy: strict-origin-when-cross-origin`; the CSP body
  carries `frame-ancestors 'none'`, `object-src 'none'`,
  `base-uri 'self'`;
- CSP comes from the family template (`web_csp()` / `desktop_csp()`,
  career's body): web deployments serve `script-src 'self'`; the
  **desktop variant** (adds `'unsafe-eval'` for the pywebview bridge)
  is served only when the server-set HttpOnly `desktop_csp` marker cookie
  is present and valid for the live shell/session/boot (the
  `desktop_marker` predicate; `HeaderPolicy.marker_cookie`, default
  `nx_desktop_csp`). Query parameters (`?shell=`) never mark CSP; a
  stale/missing marker keeps the strict web CSP. `web_csp=None` emits no
  CSP (health's API+separate-SPA-origin shape);
- `hsts_behind_proxy=True` emits `Strict-Transport-Security` only when
  the client's connection arrived over https (`X-Forwarded-Proto`'s
  first — client-side — hop, else the ASGI scheme); HSTS otherwise
  stays at the nginx layer.

Contract cases 20 + 21; `tests/test_headers.py` proves them kit-side.

## Token & session security

- Key separation (SESSION/REFRESH/DATA) — cross-kind verification
  fails (case 12). Pin the three keys via env in containers.
- Refresh tokens rotate on use; replay revokes the family + bumps
  `ver` (theft detection). Rotation is compare-and-swap — concurrent
  refreshes cannot double-rotate.
- `ver` bumping is the global kill switch: password change, admin
  reset, force-logout, role change, and logout-all all bump it, and
  every authenticated request re-checks it.
- Cookies: `HttpOnly` access/refresh, `SameSite=lax`, `__Host-` +
  `Secure` in TLS mode; CSRF double-submit on every non-safe
  cookie-authenticated request; stale jars cleared at bootstrap.
- Deactivated accounts (`is_active=false`) are refused on **every**
  authenticated surface — not just at login.

## Desktop / DIM hardening

- The exchange exists only on desktop-identity entrypoints and answers
  404 before any cookie/credential/CSRF check on server/web or
  authenticated desktop; open desktop with a valid session/refresh
  cookie answers 403 (valid cookies untouched; stale/invalid auth
  cookies cleared/ignored).
- Shell-attached: boot-bound HttpOnly SameSite=Strict `<prefix>shell`
  cookie (one-time process-memory codes, ~30 s TTL, single-use,
  boot-bound) gates `session`/`management` routes; `public`/`bootstrap`
  skip and `machine` bypasses only after credential verification. The
  retired `?shell=` query and shell header are not accepted.
- `POST /api/v1/auth/refresh` is exact `bootstrap_kind: refresh`:
  refresh-only credential, body ignored, configured-origin `Origin`
  equality (never `Host`; unconfigured server fails closed unless
  loopback, desktop loopback accepted), cross-origin/`null` 403.
- Shell-less (dev): exchange remains loopback peer+Host+code only — a
  mis-bound dev server cannot hand owner sessions to remote callers
  (403).
- `local-boot` dies when the instance leaves `open`; mode flips are
  admin-only and never launch-time.
- Route classes (`nx_auth.route_classes`, vendored canonical JSON):
  normalization 400, mixed declarations fail boot, `/api` catch-all is
  fail-closed 401, machine routes reject cookies/session JWTs (403),
  management rejects device/machine tokens (403).

## Step-up

`nx_auth.stepup` owns the closed `StepUpAction` vocabulary (`role_change`,
`grant_admin`, `export`, `break_glass`, `mfa_change`, `tenant_switch`,
`bulk`, `reset_credential`, `force_logout`, `delete`, `ai_config`,
`persona_admin`, `tool_connector`) and the enforcement point. The proof
mechanism is chosen by the product because only the product knows which
factors its accounts enrolled (local password, TOTP/recovery, WebAuthn,
federated assertion). From 0.8.0 the kit ships a reusable **password**
mechanism; its persistence stays product-owned.

`ai_config` (AI provider/model/task/settings configuration), `persona_admin`
(persona publish/default/lock/delete) and `tool_connector` (MCP/tool
connector settings and credential-token operations) are the product-delta
configuration actions. The closed-set doctrine is unchanged: a proof for
one action never authorizes another.

- `install()` **requires** an explicit `step_up_mode`:
  - `"mechanism"` requires a `StepUpVerifier` (or a `step_up_store`, which
    installs the kit's `PasswordStepUpVerifier`); the kit's user-admin
    role/activation, reset-password and force-logout endpoints refuse a
    missing proof with **403**
    `{"code": "step_up_required", "action": "…"}` and audit the outcome
    (`auth.step_up`, `ok`/`denied`). Deactivation selects
    `force_logout` (a payload that also changes the admin grant needs
    both proofs).
  - `"delta"` is the explicit, recorded product-local exception (no
    verifier; the product records its dated exception).
  - A missing mode, `mechanism` without a verifier/store, `delta` with a
    verifier or store, or a store that does not belong to the configured
    `PasswordStepUpVerifier` fails install/boot rather than silently
    skipping the check.
- Products can gate their own routes with
  `Depends(require_step_up(StepUpAction.EXPORT))`.
- Instance transitions use password re-verification as their step-up
  mechanism (the `open → authenticated` owner-credential case is the
  documented §4.5 exception where the password is being set).

### Password mechanism (opt-in, 0.8.0)

```python
from nx_auth import install
from nx_auth.stepup import PasswordStepUpVerifier

install(
    app,
    ...,
    step_up_mode="mechanism",
    step_up=PasswordStepUpVerifier(store),  # or step_up_store=store
)
```

The product implements `StepUpProofStore` (`register` / `valid`) as a SQL
table keyed by the session family, so a proof issued by one worker is seen
by every worker and survives a restart. `InMemoryStepUpStore` ships for
tests and single-process deployments only.

With the password mechanism configured, `POST /api/v1/auth/step-up` is
mounted (and answers 404 otherwise). It requires an authenticated session
**and** CSRF, takes `{"action": <StepUpAction>, "password": "…"}`, and:

- verifies the caller's current password through the kit's user store and
  password helper — the password is never persisted, logged or audited;
- registers a proof bound to the **session family** and the requested
  action for `PasswordStepUpVerifier.ttl_seconds` (default 600);
- fails closed: missing `principal.family_id` ⇒ **403**
  `{"code": "step_up_unavailable"}` (a family-bound proof is impossible),
  wrong password ⇒ **401** `{"code": "step_up_failed"}` (one generic answer,
  no oracle) plus a `denied` audit row, unknown action ⇒ **422**;
- rides the same per-IP/per-email auth rate limit and the login lockout
  counter as the other password-confirming actions (**423** while locked);
- audits issuance (`auth.step_up`, `ok`). A proof is reusable inside its
  TTL but never authorizes another action or another session family.

The verifier only checks the store: `install()` never writes proofs itself.
A product that wants TOTP/WebAuthn supplies its own `StepUpVerifier` and
owns proof issuance — no store, no kit endpoint.

## Audit

`kit.record(actor, action, resource, outcome=…)` writes through the
configured `AuditSink` (`NullAuditSink` by default; products supply
their own row sink — `nx_auth.install.audit_rows(engine)` is a
reference extractor).

Admin mutations that must never lose their audit row use the
transactional path instead: `TransactionalUserStore.apply_user_mutation`
calls `TransactionalAuditSink.record_in_session(session, event)` before
commit. `SqlUserStore`/`SqlAuditSink` implement both, so the role/status
change, reset-password and force-logout either commit with their audit
row or roll back together (injected-failure tests prove it). A custom
store must implement the documented `apply_user_mutation` contract (see
[integration.md](integration.md#stores-consumer-owned-schema)); a store
without it is refused with 500 rather than falling back to a separate
best-effort commit. `NullAuditSink.record_in_session` raises
`AuditUnavailableError`, so audit-disabled installs cannot silently
succeed for required admin mutations.

The last-admin guard locks the admin rows, applies the proposed change,
then counts **active** admins (`is_admin AND is_active`) in the same
transaction. PostgreSQL uses ordered `SELECT … FOR UPDATE`; SQLite, where
that is a no-op, takes `BEGIN IMMEDIATE` so separate processes sharing
the database serialize the read-count-write. Audit rows may carry
bounded non-secret `details` (capped by `bounded_details`); never put
credentials, tokens or hashes there.

### Kit action vocabulary

| Action | When | `resource` | `outcome` |
|---|---|---|---|
| `auth.register` | account created | new user id (actor = client IP) | — |
| `auth.login` | successful login | user id | — |
| `auth.login` | failed / unknown email | user id or the email (actor = client IP) | `denied` |
| `auth.refresh` | successful rotation | family id | — |
| `auth.refresh` | replay of rotated token | family id | `reuse-denied` |
| `auth.logout` / `auth.logout_all` | sign-out flows | user id | — |
| `auth.session_revoke` | `DELETE /me/sessions/{id}` | family id | — |
| `auth.session_revoke_others` | `POST /me/sessions/revoke-others` | user id | — |
| `auth.password_change` | `PATCH /me/password` | user id | — |
| `auth.account_delete` | `DELETE /me` | user id | — |
| `auth.account_delete` | `DELETE /me` refused because the caller is the last admin | user id | `denied` |
| `auth.demo_login` | demo sign-in (denied on non-demo) | demo user id | `denied` |
| `auth.desktop_exchange` | DIM boot exchange | owner id | — |
| `admin.user_update` | role/status change | target user id | — |
| `admin.password_reset` | admin-set password | target user id | — |
| `admin.force_logout` | forced family revocation | target user id | — |
| `admin.instance_transition` | `PATCH /admin/instance` | instance | — |
| `auth.step_up` | step-up proof issued / accepted / refused | action name | `ok` / `denied` |

`actor` is the acting user id — or the **client IP** for
pre-authentication denials (there is no user yet). Products are
expected to record **reads** as well as writes on their own surfaces
(contract §20) — the kit's sink is the transport, not the
policy.

## Threat-model notes

Assumed adversaries:

| Adversary | Defense |
|---|---|
| Network attacker (no TLS) | products terminate TLS; `cookie_secure` enforces `__Host-`/`Secure` cookies; HSTS is the product's reverse proxy |
| Stolen refresh token | rotation + replay detection revokes the family and kills the access tokens too |
| Stolen access token | short TTL (60 min default) + `ver` bump kill switch + per-family logout |
| CSRF / ambient cookie abuse | double-submit CSRF + `SameSite=lax` + cookie-less Bearer exempt by design |
| Cross-app cookie confusion on shared hosts | configured-name cookie resolution; stale-jar clearing at bootstrap |
| Brute force | lockout + dual rate-limit buckets + generic errors + dummy-hash timing |
| Local dev misbinding | loopback-only DIM when the shell gate is disarmed |
| Insider with DB access | DB is the trust root by design; keys live outside the DB (env/keyring) |

## Known gaps (tracked, not shipped silently)

1. Multi-replica rate limiting / lockout requires a shared store (S-P5).
2. Password breach screening (S-P3) and email verify/reset flows (S-P4)
   are planned, not present — password auth is the only factor unless a
   product adds TOTP (health does; kit core does not yet, S-P2). The
   kit ships the opt-in DB-backed **password** step-up mechanism
   (`PasswordStepUpVerifier` + a product `StepUpProofStore`); TOTP/WebAuthn
   proofs remain product-local by design.
3. WebAuthn/passkeys (S-P1) and OIDC (S-P7) are demand-gated.
4. External penetration testing (S-P6) gates any public-internet
   deployment.

Report security issues to the family maintainer (see the repo's
`SECURITY.md`).
