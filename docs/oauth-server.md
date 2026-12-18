# Native-device / MCP OAuth server (`nx_auth.mcp_oauth`)

The family's native-device/MCP authorization server module (ADR-0088 / plan
258 T2.3). It is **opt-in** and **remote default-off**:

- importing it requires the optional `native-oauth` extra (`authlib==1.9.5`,
  `joserfc==1.8.0`, existing `cryptography>=42`); a base install fails with a
  clear message naming `neuronection-auth-kit[native-oauth]`.
- no metadata or authorization-server route is exposed unless
  `MCP_REMOTE_ENABLED=true` is passed to `mount_mcp_oauth`/the environment;
  missing or unrecognized values resolve to `false` (`MCP_REMOTE_ENABLED=false`
  in every product while H0.4 external gates remain open).
- the module is not the provider-delegation client in [oauth.md](oauth.md);
  that module binds external providers, this one is the product's own
  authorization server for MCP clients.

## Surface and route classes

`mount_mcp_oauth(app, service=service)` is the only supported mount path; it
is default-off (`MCP_REMOTE_ENABLED=false`). `build_oauth_router` requires
`remote_enabled=True` and calls `service.check_ready()` (epoch, revocation
and replay store probe) before exposing any route; `mcp_oauth_route_rules()`
defaults to remote disabled. Pass `mcp_oauth_route_rules(remote_enabled=True)`
for the module's routes when remote is explicitly enabled:

- `public` (endpoint-specific proof only; cookies are never authority;
  token/authorize/device/revoke responses `Cache-Control: no-store`; no
  token/code accepted in the query or written to logs):
  `/api/v1/oauth/{authorize,token,device_authorization,revoke,jwks.json}`,
  `/.well-known/oauth-authorization-server`,
  `/.well-known/oauth-protected-resource`,
  `/.well-known/oauth-protected-resource/api/v1/mcp-server`.
- `session`: exact `/api/v1/oauth/consent` — browser confirmation with CSRF
  and step-up `TOOL_CONNECTOR` (`GET` renders the consent page, `POST`
  approves/denies a device user code or an authorization request).

`GET /api/v1/oauth/authorize` validates the request and redirects to the
session consent page with the non-secret OAuth parameters; the authorization
code itself is issued only by the session-protected consent approval
(`POST /api/v1/oauth/consent`).

## Metadata (RFC 8414 / RFC 9728)

`authorization_server_metadata()` and `protected_resource_metadata()` derive
`issuer` and `resource` from the configured public base URL (the issuer is
normalized to `scheme://host[:port]`), **never** from the request `Host`.
The canonical resource is `<issuer>/api/v1/mcp-server`; the path-inserted
protected-resource metadata is served at
`/.well-known/oauth-protected-resource/api/v1/mcp-server` (and the root
`/.well-known/oauth-protected-resource` returns the same document).

Metadata advertises `code` + S256 PKCE, authorization_code / refresh_token /
device_code grants, `token_endpoint_auth_methods_supported: ["none"]`,
`authorization_response_iss_parameter_supported: true`, and the closed
product scopes. It omits `registration_endpoint` (DCR is off) and omits
`dpop_signing_alg_values_supported` unless `dpop_required=True`.
`www_authenticate_header()` produces the 401 `Bearer` (or `DPoP` when
enabled) challenge with `resource_metadata` and `scope`.

## Clients, authorization code + PKCE, device grant

- **Clients:** `AllowlistedClientRegistry` resolves static allowlisted
  `OAuthClientRecord`s plus an optional guarded CIMD hook;
  `register_dynamic` raises `DynamicClientRegistrationDisabled` (DCR off).
- **Redirects:** exact registered loopback redirects only — host must be
  `127.0.0.1` or `[::1]`, never `localhost`, with no userinfo, query or
  fragment. Anything else is `invalid_request`.
- **PKCE:** S256 only via Authlib's RFC 7636 primitive; `plain`/missing/
  malformed challenge or verifier is rejected. A failed exchange still
  consumes the code (one shot, TTL ≤5 minutes).
- **Authorization request/callback:** `state` is required, the configured
  `iss` is returned (RFC 9207) and validated by
  `validate_authorization_callback`; `resource` must equal the canonical MCP
  resource; scopes must be in the closed allowlist and the client's scopes.
- **Device grant (RFC 8628):** `start_device_authorization()` issues a
  high-entropy opaque `device_code` (stored hashed) and a 12-character
  high-entropy `user_code` (stored hashed; never placed in the
  `verification_uri`). TTL 600 s, poll interval 5 s with `slow_down`
  (+5 s) on early polls, `authorization_pending`, `expired_token`,
  `access_denied`, and single-use approval consumption. Consent attempts
  are rate-limited (`too_many_requests`, 429).

## Refresh families, revocation, tokens

- **Access token:** closed `mcp_access` ES256 JWT (≤300 s) with `iss` =
  configured public base, `aud` = `<issuer>/api/v1/mcp-server`, `sub`,
  `binding_id`, `client_id`, closed `scope`, `iat`/`exp`/`jti`, `epoch`
  and optional `cnf.jkt` only for DPoP-bound tokens. Verification rejects
  issuer, audience, kind, algorithm (`none`/HS* refused), unknown `kid`,
  future `iat` beyond 60 s skew, TTL over 300 s, expired, wildcard/unknown
  scopes, wrong `binding_id`, stale/revoked epoch (restore or key removal),
  replay (`ReplayStore` unique `(binding_id, jti)` and separate DPoP proof
  replay), revocation, and DPoP downgrade/upgrade mismatches.
- **Client grants/scopes:** stored `grant_types` are enforced per flow
  (`unauthorized_client`); clients must declare explicit non-empty closed
  scopes (no implicit all-scope grant); CIMD resolution must return the
  requested `client_id`; DPoP-bound refresh families require the same
  `jkt` on refresh.
- **Refresh families:** opaque 256-bit secrets (SHA-256 at rest, never a
  JWT/`token_kind`), rolling ≤ absolute ≤30 days. Rotation is an atomic CAS
  (`rotate_if_current`); response loss or concurrent reuse of a rotated
  token revokes the family and increments/revokes the affected epoch.
- **Revocation:** `POST /api/v1/oauth/revoke` accepts refresh secrets and
  `mcp_access` JWTs (revoking by `jti`), returns `200 {}` `no-store`, and
  never reveals whether the token existed.

## Signing keys, activation and JWKS

`McpSigningKeys` is separate from `KeyRing` (`SESSION_KEY`/`REFRESH_KEY`/
`DATA_KEY`):

- env: `<P>_MCP_SIGNING_KEY`, `<P>_MCP_SIGNING_KEY_PREVIOUS`,
  `<P>_MCP_SIGNING_KID` (raw JWK JSON or PEM), plus
  `<P>_MCP_SIGNING_KEY_PREVIOUS_UNTIL` (fixed ISO timestamp required with
  `_PREVIOUS`, at most 30 days ahead); or 0600
  `config_dir/mcp_signing_keys.json` with persisted `overlap_until`.
  Environment previous keys do not silently renew their overlap on boot.
- desktop/local may generate the 0600 file; **server mode requires**
  configured env/file and fails boot if absent, malformed, weak (non-EC or
  curve other than P-256), duplicate kid/material, or if private material
  appears in public material (`d`/`p`/`q`/…). File permissions looser than
  0600 are rejected.
- the active key signs ES256; previous keys verify only during a bounded
  overlap (≤30 days). `rotate()` promotes a new key and keeps old active as
  previous; expired previous keys are dropped. `remove()` on a trusted key
  bumps the epoch and revokes earlier epochs. Unknown `kid` ⇒ 401.
- `JWKS` exposes only `kty/crv/x/y/kid/alg/use` (never `d`), with
  `Cache-Control: public, max-age=300`.

## DPoP decision layer (default off)

No `pydpop`; `nx_auth.mcp_oauth.dpop` is a reviewed RFC 9449 decision layer
over joserfc JWS/JWK + cryptography: ES256-only allowlist (matching the
metadata), `typ=dpop+jwt`, public-only embedded `jwk`, `htm`, normalized
`htu`, `iat` freshness, `jti` replay via `ReplayStore` (also at resource
verification), `ath` for access tokens and an optional server nonce
(`use_dpop_nonce`). It is off by default:
`dpop_required=False`, metadata does not advertise DPoP, and token issuance
returns `Bearer`. When enabled, the token endpoint requires `DPoP`, issues
`token_type: "DPoP"` tokens bound via `cnf.jkt`, rejects DPoP-bound tokens
presented as Bearer, and rejects Bearer tokens. Enabling it requires
security-review acceptance; the default-off behavior stays the spec.

## Store/restore ownership, atomicity, fail-closed outages

Auth-kit ships protocols only — production schemas are product-owned Alembic
migrations implementing them:

`OAuthClientGrantStore`, `AuthCodeStore`, `DeviceCodeStore`,
`RefreshFamilyStore`, `ReplayStore`, `EpochStore`, `RevocationStore`.

In-memory and SQLite reference stores in `nx_auth.mcp_oauth.store` are **for
tests only** (no production schema in auth-kit). Every store method raises
`StoreUnavailable` on outage; the HTTP surface maps it to `503` with
`error=temporarily_unavailable` and `Cache-Control: no-store` (deny, never
bypass). Unique constraints/CAS enforce one-shot auth codes, single device
approval consumption, replay uniqueness `(binding_id, jti)`, and refresh CAS
across workers.

### `ensure_epoch_ready()` runbook

Products call `ensure_epoch_ready()` (or `initialize_epoch_store()` on a
fresh install) before mounting/serving any MCP route or authorization-server
route; `mount_mcp_oauth()` also checks that the epoch store is initialized.

1. **Store unavailable** ⇒ raises `StoreUnavailable` — fail closed (503/deny),
   do not serve MCP. The clean path also probes the revocation store and
   optional `replay_store` (`is_epoch_revoked` / `is_claimed`).
2. **Uninitialized** ⇒ raises `EpochNotReady` unless
   `initialize_if_missing=True`; fresh installs call `initialize_epoch_store()`
   (epoch 1, restore marker set).
3. **Restore marker or expected-epoch mismatch** ⇒ increments the epoch,
   calls `RevocationStore.revoke_all(reason, before_epoch=new_epoch)`, stores
   the new restore marker, and invokes the optional `also_revoke` hook
   (product purge of replay/receipts/payloads) **before** serving.
   Artifacts from older epochs (access JWTs with an older `epoch` claim,
   refresh families, device codes, auth codes, bindings checked by the
   product with their epoch) are rejected.
4. **Public endpoint hardening:** token/device/revoke bodies are capped
   before/while streaming (`MAX_BODY_BYTES`), identifiers are shape-checked
   before rate-limit keying, and per-IP public rate limiting runs before
   body parsing. The in-process limiters accept a `rate_limit_hook(bucket,
   key)` seam so multi-worker products can share a limiter backend.

Backup/restore procedure: restore the database, boot with the restore marker
from the current deployment (or bump `expected_epoch`); mismatch performs the
epoch bump/revocation; old devices, refresh families and replay entries from
the restored backup are rejected. Reference tests in
`tests/test_mcp_oauth_store.py` cover uninitialized, outage, marker mismatch,
epoch mismatch and two-worker atomicity.

## Not in scope

No production schema, no shared MCP runtime, no Cloudflare/TLS/real-harness
enablement, and no remote claim while `MCP_REMOTE_ENABLED=false`. H0.4
external gates stay blocked in dev evidence.
