# Endpoints

All kit routes are mounted under `/api/v1/…` by `install()`. The auth
router is exempt from session enforcement (it *is* the authentication);
everything else is enforced (see [enforcement.md](enforcement.md)).

## `/api/v1/auth` — auth flows

| Method & path | Auth | Behavior |
|---|---|---|
| `POST /register` | — | create account (when `registration_enabled`), start a session family, set cookies. The first user created on an instance bootstraps admin (§12, applies when `is_admin` is left unspecified); the demo principal and explicit `is_admin=False` creations never do (§13). **404 on `open` instances** (§11.3 — personal devices have no self-signup; users come from the admin surface). 422 on password-policy violations. |
| `POST /login` | — | verify password (dummy-hash compare on unknown users — no enumeration), enforce lockout (**423** when locked), rotate failure counters, issue session family + cookies. Generic `Invalid email or password` on failure. Mounted on `open` instances too: password holders created via the admin surface must authenticate for the open→authenticated transition (§4). |
| `POST /refresh` | refresh cookie / Bearer refresh token — exact `bootstrap_kind: refresh` | endpoint credential only; access/session cookie ignored as authority; any body ignored (empty/non-JSON accepted); a present `Origin` must match `AuthConfig.public_origin` in server/web (or the loopback listener in desktop/local or unconfigured loopback-only server); cross-origin/`null` ⇒ 403; not loopback/Host-bound in server/web; CSRF-exempt exact path; no-store; rotation with reuse detection (replay ⇒ family revoked + `ver` bump + **423**). |
| `POST /logout` | session | revoke the current family, clear session + shell + marker cookies. |
| `POST /logout-all` | session | revoke every family for the user, bump `ver`, clear all cookies. |
| `GET /me` | session | the `PublicUser` shape (`id`, `email`, `full_name`, `is_admin`, `is_active`) — never hashes/counters. |
| `POST /demo` | — | demo login — answers only on `demo_mode=true` instances (else 401/404), mints the fixed `demo_user_id` identity (never admin, even as user #1). |
| `POST /step-up` | session + CSRF | password proof for a sensitive action: `{"action": <StepUpAction>, "password": "…"}`. `200 {"action", "expires_at"}` registers a family/action-bound proof for the configured TTL; wrong password **401** `{"code": "step_up_failed"}` (generic) + denied audit, no session family **403** `{"code": "step_up_unavailable"}`, unknown action **422**. Mounted only with the password step-up mechanism (404 otherwise). |
| `POST /desktop/exchange` | bootstrap `exchange`: JSON `{code}` + loopback peer/Host + same-origin loopback `Origin` | Desktop Identity Mode only — see [desktop-mode.md](desktop-mode.md). Server/web or authenticated desktop ⇒ **404 before any cookie/credential check**; open desktop valid session/refresh cookie ⇒ **403** (valid cookies untouched; stale cleared/ignored); sets session + shell + marker, no-store. |
| `POST /shell/exchange` | bootstrap `exchange`: JSON `{code}` + loopback peer/Host + same-origin `Origin`; session re-arm also needs valid session + `X-CSRF-Token` | arms/refreshes only shell + CSP marker, never mints/changes/clears a session; desktop only (404 server/web). |

Register and login are rate-limited per IP and per email
(`auth_rate_per_minute` / `auth_email_rate_per_minute`), and both are
path-aware CSRF-exempt (stale-jar replacement).

## `/api/v1/me` — self-service (session required)

| Method & path | Behavior |
|---|---|
| `GET /sessions` | list the user's session families (device label from `User-Agent`, `ip`, `user_agent`, throttled `last_seen_at`; the current family is marked) |
| `POST /sessions/revoke-others` | revoke every family **except** the caller's (200 `{"revoked": n}`); the current device stays signed in and `ver` is **not** bumped |
| `DELETE /sessions/{family_id}` | revoke one family (204) — used for "sign out this device"; a foreign/unknown id is a hidden 404 |
| `PATCH /password` | change password (current password confirmed, policy-checked); other families die and the caller is re-cookied into a fresh family |
| `DELETE /me` | delete the account (password confirmed, 204); cascades fully. A caller who is the **last admin** is refused with 403 (the refusal is audited) |

## `/api/v1/admin` — guard-railed management (admin required)

| Method & path | Behavior |
|---|---|
| `GET /users` | user listing with activity counts (§12 `PublicUser` rows + counts) |
| `PATCH /users/{user_id}` | activate/deactivate, promote/demote — guard rails: no self-demotion, no self-deactivation, no last-admin demotion; role/status changes bump `ver` (sessions die) |
| `POST /users/{user_id}/reset-password` | admin-set new password (policy-checked, min length enforced); forces logout of the target's families |
| `POST /users/{user_id}/force-logout` | revoke all of the target's families + `ver` bump |
| `PATCH /instance` | instance-mode transition via `request_transition` — admin **and** password confirmation; guard-railed (see below) |

Non-admins get **403** (case 7). Role/activation, password-reset and
force-logout write the required audit row **in the same transaction** as
the store change: an audit-write failure rolls the mutation back (500).
The last-admin guard locks and counts admin rows inside that
transaction, so concurrent demotions cannot remove the final admin.

`install()` requires an explicit step-up mode. With
`step_up_mode="mechanism"` (and a `StepUpVerifier`), `PATCH /users/{id}`,
`reset-password` and `force-logout` require a fresh proof for the
matching `StepUpAction` and answer **403**
`{"code": "step_up_required", "action": "…"}` otherwise. Deactivation
selects `force_logout`; a payload that also changes the admin grant
requires both actions. `step_up_mode="delta"` is the explicit
product-local exception; an unconfigured install fails boot
([security.md](security.md#step-up)).

Pass a product `StepUpProofStore` as `step_up_store` (or
`step_up=PasswordStepUpVerifier(store)`) to use the kit's password proof:
`POST /api/v1/auth/step-up` then issues the proofs the verifier reads.
Products that bring another factor (TOTP/WebAuthn) keep their own proof
issuance and mount no kit endpoint.

### Instance transitions

`nx_auth.instance.request_transition` is the only mode-change path:

- target must be a known mode (unknown ⇒ refusal);
- `open` on a server entrypoint is refused;
- the change is an admin action with password confirmation at the
  endpoint layer;
- products surface it as `PATCH /api/v1/admin/instance`
  (`{"auth_mode": "…"}`).

**Special case (contract §4.5):** when the *password-less
implicit owner* (DIM) performs an `open → authenticated` transition,
the request's `password` **sets** that owner's credentials — the owner
becomes a normal admin user. Re-verification cannot apply to a row
without a password; every other caller must send their current password
(403 on mismatch, generic error).

## Request bodies

| Endpoint | Body |
|---|---|
| `POST /auth/register` | `{"email" (3..320), "password" (1..1024), "full_name" (≤200, default "")}` |
| `POST /auth/login` | `{"email", "password"}` |
| `POST /auth/refresh` | empty (identity rides the refresh cookie) |
| `POST /auth/step-up` | `{"action": <StepUpAction>, "password"}` |
| `PATCH /me/password` | `{"current_password", "new_password"}` |
| `DELETE /me` | `{"password"}` |
| `PATCH /admin/users/{id}` | `{"is_active"?, "is_admin"?}` (both nullable; omitted = unchanged) |
| `POST /admin/users/{id}/reset-password` | `{"new_password"}` |
| `PATCH /admin/instance` | `{"auth_mode"? ("open"\|"authenticated"), "password"}` |

Password policy (min length, 72-byte cap) is enforced on every
password field server-side — body-level `min_length=1` is transport
validation only, not the policy.

## Response shapes

Session-minting endpoints (`register`, `login`, `refresh`, `demo`,
`desktop/exchange`) answer with the **`PublicUser`** body and set the
cookie family (`nx_access`, `nx_refresh`, `nx_csrf`) — tokens never
appear in the body:

```json
{ "id": "…uuid…", "email": "user@example.com", "full_name": "…",
  "is_admin": false, "is_active": true }
```

| Endpoint | Body |
|---|---|
| `GET /auth/me` | `PublicUser` (from the verified principal) |
| `GET /me/sessions` | `[{ "id", "client_label", "ip", "user_agent", "last_seen_at", "created_at", "expires_at", "revoked_at", "current" }]` — response is `Cache-Control: private, no-store` (with `Pragma: no-cache`); `ip`/`user_agent` are cleared on revoke; expired unrevoked families have all device facts cleared lazily; `last_seen_at` moves at most once per ~5 minutes |
| `GET /admin/users` | `[{ "id", "email", "full_name", "is_admin", "is_active", "created_at", "activity_count" }]` |
| `POST /admin/users/{id}/reset-password`, `force-logout`, `DELETE …` | 204, empty |
| `PATCH /admin/instance` | `PublicUser`/state JSON + audited transition |

## Worked example

```bash
# register (sets the cookie family in the jar)
curl -c jar -X POST localhost:8000/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"me@example.com","password":"correct-horse-battery"}'
# → 201 {"id":"…","email":"me@example.com","full_name":"","is_admin":false,"is_active":true}

# authenticated call (cookie) — no CSRF needed for GET
curl -b jar localhost:8000/api/v1/auth/me

# non-safe call needs the double-submit echo
CSRF=$(grep nx_csrf jar | awk '{print $NF}')
curl -b jar -X POST localhost:8000/api/v1/me/password \
  -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"current_password":"correct-horse-battery","new_password":"a-longer-new-passphrase"}'
```

## Error shapes

| Status | Used for |
|---|---|
| 400 | malformed request (e.g. bad profile binding header at the product layer) |
| 401 | missing/invalid session, deactivated user, wrong credentials, demo/local-boot on the wrong instance |
| 403 | CSRF mismatch, non-admin on admin routes, wrong tenant/ownership, non-loopback DIM caller, last-admin self-deletion refusal |
| 404 | DIM exchange on server entrypoints; foreign resource ids (products must 404 foreign ids so they are indistinguishable from missing ones) |
| 422 | password policy violations (min length, 72-byte bcrypt cap), schema validation |
| 423 | locked account; refresh-token replay (family revoked) |

Login/register errors are deliberately generic (case 10) — response
shape, status, and timing must not reveal whether an email exists.
