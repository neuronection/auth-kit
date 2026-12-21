# Integration

## Install

```bash
pip install neuronection-auth-kit        # or: uv add neuronection-auth-kit
```

Development in the family workspace uses a path source:

```toml
# pyproject.toml
[tool.uv.sources]
neuronection-auth-kit = { path = "../auth-kit", editable = true }
```

> **CI note:** the path source resolves locally only. Before a product
> can build from a clean clone on CI, the kit must be published (git
> ref or registry) and the source switched. Coordinate with the family
> maintainer; a git-ref dependency keeps CI simple.

## `install()`

```python
from pathlib import Path

from fastapi import FastAPI
from nx_auth import AuthConfig, KeyRing, install
from nx_auth.sqlalchemy_stores import (
    SqlInstanceStore,
    SqlProfileStore,
    SqlSessionStore,
    SqlUserStore,
    create_all,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

engine = create_engine("sqlite:///app.db")
create_all(engine)                 # or your own migration
factory = sessionmaker(engine)

app = FastAPI()
kit = install(
    app,
    config=AuthConfig(
        iss="study",
        identity_mode="server",
        public_origin="https://study.example.com",  # resolved product base URL
    ),
    ring=KeyRing.load_or_generate(Path("secret.key"), "SA"),
    users=SqlUserStore(factory),
    sessions=SqlSessionStore(factory),
    profiles=SqlProfileStore(factory),
    instance=SqlInstanceStore(factory),
    step_up_mode="delta",
    shell_secret=None,             # desktop entrypoints only (see desktop-mode.md)
)
```

`install()` returns the `AuthKit` handle:

| Member | Purpose |
|---|---|
| `kit.config` | the effective `AuthConfig` |
| `kit.ring` | the `KeyRing` |
| `kit.state` | live `InstanceState` (auth_mode / demo_mode) |
| `kit.shell_secret` | server-side per-boot helper secret or `None` (gate disarmed) |
| `kit.shell_bootstrap` | `ShellBootstrapStore` (one-time codes + boot-bound cookie values) |
| `kit.issue_shell_code()` | mint a one-time code for `js_api` (never URL/storage/log) |
| `kit.record(actor, action, resource, …)` | write an audit event through the configured `AuditSink` |
| `kit.ensure_profile(user_id)` | auto-provision the Default profile (§6) |
| `kit.provision_owner()` | create/return the implicit desktop owner (DIM) |

What gets mounted (in order): the `auth`, `shell`, `me`, and `admin`
routers (plus the desktop router when `identity_mode="desktop"`), then
middleware outermost → innermost: `RouteClassMiddleware`,
`ShellGateMiddleware`, `CsrfMiddleware`, `SessionAuthMiddleware`.
Endpoint dependencies are available as
`nx_auth.deps.get_current_user`, `require_admin`,
`get_optional_principal`.

Products declare `AuthConfig.route_rules` (or `install(route_rules=…)`)
against the vendored canonical route-class contract; when omitted,
auth-kit uses a backward-compatible default rule set built from
`auth_exempt_prefixes` plus the kit's own bootstrap routes and a
fail-closed `/api` catch-all. `machine_verifier` is the product seam for
verifying scoped machine credentials on `machine` routes.

`shell_exempt_prefixes` (install-time, default empty) lists
navigation-served content routes (PDF iframes, `<img>` subresources)
that skip the shell cookie gate because browsers cannot carry it on
navigations. Contract rule for every exempt route: safe-method GET,
session-authenticated, owner-scoped with 404 for foreign ids. Session
minting and state-changing routes are never exempt. See
[desktop-mode.md](desktop-mode.md).

## `AuthConfig` reference

| Field | Default | Notes |
|---|---|---|
| `iss` | — (required) | product slug, stamped into every token (`iss` claim) |
| `identity_mode` | `"server"` | `"desktop"` mounts the DIM exchange; env `<P>_IDENTITY_MODE` also selects it |
| `access_ttl_minutes` | `60` | hard-capped at 24h by `__post_init__` |
| `refresh_ttl_days` | `7` | rolling refresh lifetime |
| `refresh_absolute_days` | `30` | absolute cap on the session family; `refresh_absolute_days >= refresh_ttl_days` enforced |
| `lockout_threshold` | `5` | consecutive failures before lock |
| `lockout_minutes` | `15` | lock window; locked logins answer **423** |
| `password_min_length` | `10` | policy floor; bcrypt's 72-byte input cap is also enforced (422) |
| `registration_enabled` | `True` | closed ⇒ `POST /register` refuses (invite/first-admin flows own account creation) |
| `cookie_secure` | `False` | `True` ⇒ `__Host-` cookie names + `Secure` flags (TLS deployments) |
| `trusted_proxy_count` | `0` | how many X-Forwarded-For hops to trust for client IP (rate limits / audit) |
| `require_shell_secret` | `False` | desktop: require the boot-bound shell cookie on `session`/`management` routes (§11) |
| `route_rules` | `()` | product-declared closed route-class rules (not env-routed) |
| `public_origin` | `None` | configured public base URL (`scheme://host[:port]`, default ports canonicalized, never `Host`; not env-routed) used for refresh `Origin` equality |
| `demo_user_id` | `"00000000-…d0e0"` | fixed UUID of the demo identity (§13) |

| `auth_rate_per_minute` | `10` | per-IP rate limit on auth flows |
| `auth_email_rate_per_minute` | `30` | per-account (email) bucket |
| `auth_exempt_prefixes` | `("/api/v1/auth/", "/api/v1/health", "/api/docs", "/api/v1/shell/rendered")` | legacy default rule-set inputs; explicit `route_rules` supersede |
| `extra` | `{}` | free-form config bag for product extensions |

Derived: `access_ttl_seconds`, `refresh_ttl_seconds`,
`refresh_absolute_seconds`. `AuthConfig.from_env(prefix, iss, **overrides)`
reads the following init-time envs (missing/unparseable values fall
back to the safe defaults):

| Env | Field |
|---|---|
| `<P>_IDENTITY_MODE` | `identity_mode` |
| `<P>_AUTH_ACCESS_TTL_MINUTES` | `access_ttl_minutes` |
| `<P>_AUTH_REFRESH_TTL_DAYS` | `refresh_ttl_days` |
| `<P>_AUTH_REFRESH_ABSOLUTE_DAYS` | `refresh_absolute_days` |
| `<P>_AUTH_LOCKOUT_THRESHOLD` | `lockout_threshold` |
| `<P>_AUTH_LOCKOUT_MINUTES` | `lockout_minutes` |
| `<P>_AUTH_PASSWORD_MIN_LENGTH` | `password_min_length` |
| `<P>_REGISTRATION_ENABLED` | `registration_enabled` |
| `<P>_COOKIE_SECURE` | `cookie_secure` |
| `<P>_TRUSTED_PROXY_COUNT` | `trusted_proxy_count` |
| `<P>_RATELIMIT_AUTH` | `auth_rate_per_minute` |
| `<P>_RATELIMIT_AUTH_EMAIL` | `auth_email_rate_per_minute` |

(`iss` is a code constant, not env.) The names above are exactly
`AUTH_KNOB_ENV_NAMES`; `knob_overrides(prefix, getter)` builds the same
kwargs from a Settings-backed getter, so products route values from
their pydantic `Settings` (which merged the `.env` file and the OS
environment, OS env winning per key) instead of reading `os.environ` in
product code — `.env`-file values then reach the kit config exactly like
process-environment ones (contract case §18.14).

## Key ring

`KeyRing` holds the per-kind HMAC keys (see
[tokens-and-cookies.md](tokens-and-cookies.md)). Family standard
resolution: `KeyRing.load_for(product, config_dir)` — env
pins (`<PREFIX>_SESSION_KEY` / `<PREFIX>_REFRESH_KEY` /
`<PREFIX>_DATA_KEY`, all three or none) > 0600 `auth_keys.json` in the
config dir > generated on first run. **In containers, pin the three keys
via env** — a recreated container without a mounted config dir would
otherwise rotate keys and invalidate every session.

## Stores (consumer-owned schema)

Implement the protocols in `nx_auth.protocols` against your own models:

| Protocol | Core operations |
|---|---|
| `UserStore` | `get`, `get_by_email`, `count`, `create`, `set_login_failures`, `reset_login_failures`, `bump_token_version`, `set_password`, `list`, plus the §12 surface (`set_active`, `set_admin`, `count_admins`, `delete`, `activity_counts`, `list_for_user`) |
| `TransactionalUserStore` | `apply_user_mutation(...)` — one transaction for the role/activation/reset/force-logout change, the optional `ver` bump, the last-admin guard and the audit row; returns `None` for a missing user and raises `LastAdminError` on the guard |
| `SessionStore` | `create`, `get_by_refresh_hash`, `rotate`, `revoke`, `revoke_all_for_user`, `list_for_user`, `touch` |
| `ProfileStore` | `ensure_default` / `count_for` (Default-profile auto-provisioning, §6) |
| `InstanceStore` | `get`, `set` (the `instance_settings` rows) |
| `AuditSink` / `TransactionalAuditSink` | `record(event)` (best-effort) and `record_in_session(session, event)` (required admin audit in the caller's transaction) |

Records: `UserRecord(id, email, password_hash, full_name, is_active,
is_admin, failed_login_attempts, locked_until, token_version,
created_at)` — `user.public` renders the §12 `PublicUser` shape and
never exposes hashes/counters/stamps. `SessionRecord(id, user_id,
refresh_jti_hash, expires_at, absolute_expires_at, revoked_at,
client_label, ip, user_agent, last_seen_at, created_at)` — the device
facts are nullable, captured at issuance, and `ip`/`user_agent` are
cleared on revoke; `list_for_user` lazily clears all three
(`ip`, `user_agent`, `last_seen_at`) and persists that for the caller's
unrevoked families that are expired, while revoked families retain their
time stamps.

`nx_auth.sqlalchemy_stores` ships reference implementations plus
`create_all(engine)`; products typically copy the mapping and add
migrations. Kit ORM classes must not be added to a product's
`DeclarativeBase` metadata (registry isolation).

The kit's admin mutation endpoints require the transactional pair: a
`TransactionalUserStore` (`SqlUserStore`) and a
`TransactionalAuditSink` (`SqlAuditSink`). A store without
`apply_user_mutation` is refused with 500 instead of falling back to a
separate best-effort audit commit. Custom stores adopt the same contract
in one transaction; `tests/test_admin_store_compat.py` is the
representative integration test:

```python
def apply_user_mutation(
    self, user_id, *, is_active=None, is_admin=None, password_hash=None,
    clear_lockout=False, bump_token_version=False, guard_last_admin=False,
    audit=None, audit_event=None,
) -> UserRecord | None:
    # open ONE session/transaction and:
    # 1. if guard_last_admin: lock the admin rows (SQLite: BEGIN IMMEDIATE
    #    first; PostgreSQL: SELECT ... FOR UPDATE ordered by id)
    # 2. apply the user changes + the effective `ver` bump
    # 3. if the target was an active admin: count active admins
    #    (is_admin AND is_active) AFTER the change; zero => LastAdminError
    # 4. if audit: audit.record_in_session(session, audit_event)  # no commit
    # 5. commit; on any exception roll back and re-raise
```

`install()` also requires `step_up_mode="mechanism"` (with a
`StepUpVerifier`, or with a product `StepUpProofStore` for the kit's
password mechanism) or `"delta"` (the explicit product-local exception);
an unconfigured install fails boot (see
[security.md](security.md#step-up)). Products opting into the password
mechanism own the proof table (a SQL `StepUpProofStore` implementation
keyed by session family + action) and pass it as `step_up_store`; the kit
then mounts `POST /api/v1/auth/step-up`. The additive nullable
`audit_events.details` JSON column needs a product migration; it carries
only bounded non-secret display metadata.

## First boot

`instance_settings` is written **only when the table is empty** — via
`nx_auth.instance.initialize_instance(store, *, identity_mode,
auth_mode_env, demo_mode_env, product=…)`, the single family
implementation of the §4 init rules: the env value is used
when legal (`open` is refused on a server entrypoint and becomes
`authenticated` with a loud warning; unknown values fail closed to
`authenticated`), else the §4 default (`open` on desktop,
`authenticated` on server); `demo_mode` is written explicitly either
way. Afterwards the row is authoritative and changes go through
`nx_auth.instance.request_transition` (admin action, guard-railed).
Call it through your own `PATCH /api/v1/admin/instance` endpoint — the
kit does not expose mode changes on the auth router.

## Boot guards

`nx_auth.boot.validate_boot_config(...)` is the family fail-soft-in-dev
/ abort-in-prod check: three-or-none key pins, weak-key
refusal (kit blocklist + a `weak_secrets=` hook for product fixtures),
Fernet-material `DATA_KEY` checks, and `DEBUG`/`DEMO_MODE` refusing
production boot. Call it from your lifespan when `APP_ENV=production`;
it returns non-fatal warnings to log and raises `BootConfigError` on
fatal problems.

## Upgrading between kit versions

The family doctrine is **no backwards compatibility** — kit upgrades
may tighten behavior without deprecation shims. Consumer-impacting
changes so far (see `CHANGELOG.md` for the full log):

| Change | Consumer impact |
|---|---|
| Configured-name cookie resolution | middleware/deps read only the configured access-cookie name; apps must stop assuming `__Host-nx_access` is consulted first |
| Bearer session tokens on enforced routes | cookie-less §9 clients now work on enforced `/api/*`; if a product wants to keep them out, restrict at its own layer |
| 72-byte bcrypt cap → 422 | password forms should surface the policy error; legacy >72-byte passwords hash-truncated before (bcrypt semantics) — users may need to re-set |
| CAS refresh rotation | concurrent refresh no longer double-rotates; client code that raced two refreshes now sees one 423 on the loser — acceptable, retry through login |
| Declared route classes / shell bootstrap | products adopt `route_rules`, `public_origin`, cookie shell bootstrap; `?shell=`/`X-Shell-Token` are removed |
| Deactivated users ⇒ 401 everywhere | `is_active=False` now kills live sessions on next request, not just login |

Upgrading checklist for a product: bump the dependency → run the
contract drift gate (`pytest -m contract`) → re-run the product suite →
check `CHANGELOG.md` for rows above. Destructive schema changes are
sanctioned pre-release (dev DBs recreate).

## Cookie prefixes (0.7.0)

Pass the per-app prefix when building the config — a code constant, not
env:

```python
config = AuthConfig.from_env("SA", iss="study", cookie_prefix="sa_")
```

`install()` handles the rest: CSRF middleware learns the prefixed
names, and legacy `nx_*` cookies are expired automatically on the first
response after the upgrade. Expect exactly one re-login per app.
