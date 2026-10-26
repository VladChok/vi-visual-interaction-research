# VI Access v0.2 (local implementation)

Builds on [Private Access v0.1](private-access.md), which keeps running unmodified in parallel — see **Migration** below. v0.2 replaces the flat key→session model with a `USER / KEY / DEVICE / SESSION` domain, an atomic claim, and single-active-session enforcement, plus a local OWNER dashboard (**VI Access Manager**). No Cloudflare account, Durable Objects namespace, secret, DNS record, or deploy was created or touched while building this.

## Why v0.1's files are untouched

v0.1's test suite (`tests/worker.test.mjs`) encodes a simple key→session KV contract that is structurally incompatible with the richer v0.2 domain model. Rather than force one handler to serve two different API contracts, v0.2 lives entirely in new files (`worker/v2/`, `manager/`, new scripts, new tests) and reuses only the pure, stateless crypto helpers from `worker/auth.mjs` (`sha256Hex`, `randomToken`) — read-only, nothing in `worker/auth.mjs` was changed. This is also what the accepted migration plan calls for: v0.1 and v0.2 run side by side for parallel verification; v0.1 is disabled only by a later, separate OWNER decision.

## Data model

`USER { userId, label, status: active|disabled, activeSessionId, createdAt, updatedAt }`
`KEY { keyId, userId, digest, status: unused|claimed|revoked|expired, claimedAt, expiresAt }`
`DEVICE { deviceId, userId, boundAt, deviceKind: opaque_cookie }`
`SESSION { sessionId, userId, deviceId, createdAt, lastSeenAt, expiresAt, status: active|replaced|revoked|expired|logged_out }`

Implemented in `worker/v2/store.mjs` as `createDomainStore(backend, options)`.

## Atomic claim

`store.authenticate(rawKey, { deviceId })` is the single entry point for both first-claim and repeat-login:

- Key `status === 'unused'` → **claim**: mint a device, create a session, flip the key to `claimed`. Any concurrent second caller will see `claimed` by the time its own turn runs and gets rejected (`device_mismatch`, since it has no matching device cookie).
- Key `status === 'claimed'` → **repeat login**: the caller's device cookie must match the device bound at claim time, or it's rejected. On a match, a new session is issued and the previous one is immediately marked `replaced`.

The whole read-check-write sequence runs inside an in-process `Mutex` (`worker/v2/store.mjs`) so two concurrent calls against the same store instance are strictly serialized — proven in `tests/access-v2.test.mjs` test 2 using a backend with an injected artificial delay (`withArtificialDelay`), so the test would fail if the Mutex were ever removed, not just "happen to pass" from incidental non-preemption.

**This Mutex is a local stand-in, not a simulation of Cloudflare Durable Objects.** A real DO instance already serializes requests to itself; a DO-backed implementation (sketched, unexercised, in `worker/v2/store.doStub.mjs`) would not need this Mutex at all. Workers KV is deliberately not used as the authoritative store here — its eventual consistency cannot give the atomicity this design needs.

## Device binding

A device is purely an opaque random cookie (`vi2_device`, 1-year dev default `Max-Age`), set once at claim and required (by exact match) on every subsequent login with that key. No IP, no fingerprinting, no hardware id, per the accepted design. `resetDevice(userId)` clears the binding, revokes the active session, and returns the user's claimed key to `unused` so the very next login is treated as a fresh claim — explicitly an OWNER action, not something an end user can trigger (`docs/private-access-v2.md` reiterates: use **replace key**, not **reset device**, if a key is suspected leaked).

## Session replacement

At most one active session per user, enforced in `store.authenticate()`'s session-issuing path (`startSession`): issuing a new session always marks any existing active session `replaced` in the same mutex-guarded write. `validateSession()` also enforces both an absolute TTL and an idle TTL (`DEV_DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS = 12h`, `DEV_DEFAULT_SESSION_IDLE_TTL_SECONDS = 30min` — **development defaults only, not an approved production policy**; both are constructor options on `createDomainStore`).

## Access Manager

`manager/server.mjs` — local-only OWNER dashboard, bound explicitly to `127.0.0.1` (never `0.0.0.0`). On startup it prints a one-time owner token and the dashboard URL:

```sh
npm run dev:worker-v2      # the v0.2 gate itself, http://127.0.0.1:4175/login
npm run manager            # the dashboard, http://127.0.0.1:4176/ — prints the owner token to enter on its login screen
```

Screens/actions: create user + key (raw key shown once, dismiss button clears it from the page and it is never requested again), per-user table (label, user status, key status, device claimed/unclaimed, active session, last seen), revoke key, revoke session, reset device, replace key, enable/disable user. VI semantics are applied only as status-dot colors (green=active/confirmed, yellow=unused/attention, red=revoked/destructive, blue=control/navigation, orange=edit/change) — **VI MASTER itself is not touched.**

### Manager security

No public admin route exists. Every request is checked against the expected `Host` header (defense in depth beyond the loopback bind itself). Every `/api/*` call requires the startup owner token as a custom header `x-owner-token` — never an ambient cookie, so a third-party page cannot ride the browser's cookie jar to forge a request. Every state-changing `/api/*` call additionally requires the `Origin` header to match the manager's own origin. The token is never accepted from the URL: `GET /` serves a login screen (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`) that carries no user data, the owner enters the token in a password field, and the page checks it with `POST /api/login` (token in the header, Origin-checked). The page keeps the token in a JS variable only — no URL, `localStorage`, `sessionStorage` or cookie — so reloading the page signs out. This combination (non-ambient bearer token + Host + Origin checks) is the CSRF defense — not a textbook per-form CSRF token, but appropriate for a single-owner, loopback-only tool. See `tests/manager.test.mjs` for the checks this is verified against.

## Migration (v0.1 → v0.2)

1. Issue each real user a v0.2 user/key via the Access Manager.
2. Run both gates in parallel (`4174` for v0.1, `4175` for v0.2) during dev verification — different cookie names (`vi_session`/`vi_device` vs `vi2_session`/`vi2_device`) mean they don't collide even hosted on the same origin.
3. v0.1 keys are **not** migrated automatically — there is no code path that converts a v0.1 KV key record into a v0.2 user/key.
4. v0.1 is disabled only by a later, separate OWNER decision — not part of this pass.

## Local ports (dev only)

| Port | What |
|---|---|
| 4173 | Existing ungated Atlas research server (`npm run dev`/`preview`) — untouched |
| 4174 | v0.1 private-access gate (`npm run dev:worker`) |
| 4175 | v0.2 private-access gate (`npm run dev:worker-v2`) |
| 4176 | VI Access Manager (`npm run manager`) |

## Tests

`npm test` now also runs `tests/access-v2.test.mjs` (domain store + handler route tests covering atomic claim, concurrent claim, device binding, session replacement/revocation, key revocation/replacement, reset device, disabled user, expired key/session, no-plaintext-persistence) and `tests/manager.test.mjs` (loopback-bind source check, Host/Origin/owner-token gating). `tests/worker.test.mjs` (v0.1) and `tests/site.test.mjs` (Atlas) run unchanged.

## P2.1 — Durable Object storage (local only)

`worker/v2/do/AccessUser.mjs` is the SQLite-backed Durable Object for one user — the Cloudflare counterpart of `createDomainStore()`, which stays the local adapter used by `npm run dev:worker-v2` and `npm run manager`. Nothing is wired into the gate or the Manager yet (P2.2 / P2.3), and nothing has been deployed.

- **Schema** (`worker/v2/do/schema.mjs`): `meta`, `user` (at most one row), `key`, `device`, `session`, versioned by `meta.schema_version = 1`, created in the constructor under `blockConcurrencyWhile`. Only SHA-256 digests of keys, session tokens and device tokens are stored.
- **Token formats** (`worker/v2/do/keyFormat.mjs`): key `vi2.<userId>.<tag>.<secret>`, session `vi2s.<userId>.<tag>.<secret>`; `tag` is an HMAC of `userId` under `ROUTING_SECRET` (a Worker secret, required — missing or shorter than 32 chars fails closed).
- **Atomicity**: digests and fresh tokens are computed first; every read-check-write then runs in one `ctx.storage.transactionSync()` with no `await` inside. No JavaScript Mutex.
- **Fail closed**: schema mismatch, broken invariants (e.g. two live keys), missing config or any storage error reject with a generic `storage_unavailable`.
- **Tests**: `npm run test:do` (also part of `npm test`) runs `tests/access-v2-do.test.mjs` in Wrangler's local runtime (`createTestHarness`, Miniflare/workerd) with a fake routing secret. Test-only files: `tests/do/worker.mjs`, `tests/do/wrangler.test.jsonc`. Requires Node ≥ 22 (Wrangler 4).

## P2.2 — Auth gateway on Workers + Static Assets (local only)

`worker/v2/entry.mjs` (config: `wrangler.v2.jsonc`) runs the gateway `worker/v2/gateway.mjs` in front of Static Assets (`.site-dist`, binding `ASSETS`, `run_worker_first: true`) and exports the P2.1 `AccessUser` class (binding `ACCESS_USER`, SQLite via `exports`). `worker/v2/doStore.mjs` routes each key or session token to its user's object: the HMAC tag must verify under `ROUTING_SECRET` before any object is contacted; the secret is checked inside the object. The local gate (`worker/v2/handler.mjs`, port 4175) and Manager are unchanged. `wrangler.toml` (v0.1 stub) is untouched.

- **Routes**: `GET|HEAD /login` and `POST /auth/login` are public; `POST /auth/logout` needs a session; every other path is `GET|HEAD` with a session only; anything else is 405. `/auth/login` and `/auth/logout` require a same-origin `Origin` header. Keys are read from the POST body only (max 4 KB).
- **Cookies**: `__Host-vi2_session` / `__Host-vi2_device`, `HttpOnly; Secure; SameSite=Strict; Path=/`, no `Domain`. The `__Host-` prefix forces Secure + `Path=/` and blocks subdomain-planted cookies; `Path=/` is the gate's whole scope. Logout clears the session cookie with `Max-Age=0`; a fresh session token is minted on every login (no fixation).
- **Headers on every response** (200/302/304/307/401/403/404/405/503): `Cache-Control: private, no-store`, `Pragma: no-cache`, `Vary: Cookie`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, `Content-Security-Policy: frame-ancestors 'none'`.
- **Fail closed**: missing binding or routing secret, Durable Object errors, SQLite/schema faults → `503 {"error":"unavailable"}`, assets never fetched.
- **Run locally**: `npm run dev:worker-cf` → `http://127.0.0.1:8787` (`--local`, loopback only). It needs `ROUTING_SECRET` (≥ 32 chars) from an env file outside the repo, e.g. `npx wrangler dev --config wrangler.v2.jsonc --local --ip 127.0.0.1 --port 8787 --env-file <path>`. Users can only be created by the P2.3 Manager integration, so for now the local URL shows the login page and denials.
- **Tests**: `npm run test:gateway` (`tests/access-v2-gateway.test.mjs`, also in `npm test`) drives requests through the full local server path, so it also proves `run_worker_first` (verified: flipping it to `false` makes the suite fail).

## P2.3 — Admin Worker + Manager DO backend (local only)

The Access Manager can now act on the Durable Objects through a separate **Admin Worker** (`worker/admin/`, config `wrangler.admin.jsonc`). The browser page never talks to it: only the Manager's Node server does, holding the admin token. The Atlas gateway has no admin routes.

- **Storage modes** (`manager/backend.mjs`, chosen explicitly): `MANAGER_BACKEND=local` (default — the existing `.local-dev` JSON store, unchanged) or `MANAGER_BACKEND=do` with `MANAGER_ADMIN_URL` (plain http only for loopback) and `MANAGER_ADMIN_TOKEN_FILE` (a file outside the repo). `manager/remoteStore.mjs` implements the Manager's store interface over the Admin API. The page shows which storage it is acting on.
- **Admin API**: `GET|POST /admin/users`, `GET /admin/users/:id`, `POST /admin/users/:id/{revoke-key,revoke-session,reset-device,replace-key,status}`. Raw keys appear only in the create and replace-key responses. Every response is an allow-listed projection — no digests, tokens or internal session/device ids. Unauthenticated requests get the same 401 on every path.
- **Registry**: `AccessRegistry` (SQLite DO owned by the Admin Worker, single object `registry`) lists users (`userId`, label, `pending|ready`) and keeps an audit trail. It stores no secrets and makes no access decisions; the gateway never reads it. Creation is registry-first, so a half-finished create stays visible as `pending`. `AccessUser` stays owned by the gateway Worker; the Admin Worker binds it via `script_name`.
- **Admin auth** (`worker/admin/auth.mjs`, `ADMIN_AUTH_MODE`): `dev-token` (local) = Bearer token ≥ 32 chars compared in constant time, accepted only for loopback hosts and requests without an `Origin`. `cloudflare-access` is the production boundary — implemented in P2.4-B2, see below. No mode → 503.
- **Manager state** (both modes): `GET /api/state` and the create/status responses are allow-listed too. Before P2.3 the local mode returned `device.deviceId` and `session.sessionId`, which in the local store are the device and session cookie values; they are no longer exposed. New column: **Last login**.
- **Shared local state**: two separate `wrangler dev` processes do NOT share the Durable Objects — JS RPC from the Admin Worker to an `AccessUser` in another dev session never reached the object. Cloudflare documents DO bindings via `script_name` within one dev command, where only the primary Worker gets a port. So `npm run dev:access-cf -- --admin-token-file <path outside the repo>` (`scripts/serve-access-cf-local.mjs`) runs both Workers in one Wrangler local runtime and exposes the gateway on `127.0.0.1:8787` and the Admin Worker on `127.0.0.1:8788` (no `/cdn-cgi/` Local Explorer). Then start a second Manager, e.g. `MANAGER_PORT=4177 MANAGER_BACKEND=do MANAGER_ADMIN_URL=http://127.0.0.1:8788 MANAGER_ADMIN_TOKEN_FILE=<same file> npm run manager`.
- **Tests**: `npm run test:admin` (`tests/access-v2-admin.test.mjs`, also in `npm test`). A live run on the launcher (Manager → Admin Worker → DO → Atlas login → assets → revoke via Manager → immediate denial) passed on 2026-10-24.

## P2.4-B1 — Bounded request bodies and stricter Manager Origin check (local only)

Security hardening against unlimited request-body reads, found in the P2.4-A audit (M-01, M-02, L-03, L-04). No change to the authorization architecture itself.

- **Gateway** (`worker/v2/gateway.mjs`): `POST /auth/login` used to call `request.text()` before checking the body's real size — a declared `Content-Length` under the limit (or absent entirely, as with a chunked body) let an attacker stream an unbounded body into memory. `readKeyFromBody()` now reads the stream in chunks, counting real bytes as they arrive; the moment the running count passes `MAX_LOGIN_BODY_BYTES` (4096), the reader is cancelled and no further bytes are buffered. An oversized body answers `413 {"error":"payload_too_large"}` — distinct from the existing, identical-by-design `401 {"error":"invalid_key"}` for every kind of bad key. A declared `Content-Length` over the limit is still rejected before the stream is touched at all, as a cheap first filter; it is never trusted on its own.
- **Admin Worker** (`worker/admin/handler.mjs`): `readJson()` gets the same bounded-stream treatment (`MAX_BODY_BYTES` = 4096), used by both `createUser()` and the per-user action routes. Oversized → `413`. Malformed JSON is now its own outcome — `400 {"error":"invalid_json"}` — instead of silently collapsing to `{}` and falling through into the normal (and potentially confusing) action logic. Unauthenticated requests still never reach `readJson()` at all: `handleAdminRequest()` calls the authenticator before `route()`, so an oversized or malformed body from a caller with no valid token gets the same `401` it always did, not a `413` or `400` — proven by a regression test that sends an oversized body with no token and asserts `401`.
- **Access Manager** (`manager/server.mjs`): the Node HTTP listener used to buffer the entire request (`for await (const chunk of nodeReq) chunks.push(chunk)`) before the fetch-style `Request` object — and therefore the Host check inside `manager/handler.mjs` — ever saw it. The listener is now `createNodeBridge()`, exported for tests: it checks the expected `Host` header *before* touching the body stream (a mismatched Host gets `403 Forbidden (host)` with nothing read), then reads the body with a running byte count capped at the exported `MAX_BODY_BYTES` (4096 — the Manager's API bodies are small owner-dashboard JSON payloads, the same order of magnitude as the gateway and Admin Worker). Exceeding the cap stops consumption (`req.pause()`) and answers `413` instead of calling `Buffer.concat()` on an unbounded chunk list. The real singleton (`npm run manager`, port 4176 by default) only starts when the file is run directly — guarded by an `isMainModule` check — so importing `createNodeBridge`/`MAX_BODY_BYTES` for tests never starts a second server or needs the real owner token.
- **Manager Origin check** (`manager/handler.mjs`): `hasValidOrigin()` used to treat a *missing* `Origin` header on a state-changing call as valid ("absent Origin = same-origin navigation") — but it is only ever invoked for non-GET requests, so in practice this exempted a `POST /api/*` with no `Origin` header at all from the Origin check entirely. It now requires an exact match unconditionally; a missing `Origin` on `POST /api/*` is a `403 forbidden_origin`, same as a foreign one. The owner-token header auth and the rejection of a URL-supplied token are unchanged.
- **Manager response headers** (`manager/handler.mjs`): the `json()` helper used for every `/api/*` response now also sets `Cache-Control: private, no-store` and `Referrer-Policy: no-referrer` (previously only the login-screen page carried `no-store`/`no-referrer`; API responses carried neither).
- **No logging of request bodies or the owner token** in any of the above paths; error paths still only log generic error objects, never body content.
- **Tests**: `tests/access-v2-gateway.test.mjs`, `tests/access-v2-admin.test.mjs` and `tests/manager.test.mjs` each gained P2.4-B1-prefixed regression tests — oversized body → 413 (gateway, admin, Manager), a chunked body with no `Content-Length` and a body whose declared `Content-Length` understates the real size are both still bounded and the stream is cancelled rather than drained, a malformed-JSON admin body → 400, an unauthorized admin request never reads the body, a mismatched Manager Host is rejected before any byte is read, a missing-Origin Manager `POST` is rejected, and Manager API responses carry the new headers. One existing gateway test's expectation changed from `401` to `413` for a 5000-byte unauthenticated login body, since that is the behavior this pass intentionally fixes.

## P2.4-B2 — Cloudflare Access production authenticator (local only)

Closes audit finding H-01: `cloudflareAccessAuthenticator()` in `worker/admin/auth.mjs` was a permanent stub that denied every request. It is now a real Cloudflare Access Service Auth verifier. No Cloudflare resource was created and no real Cloudflare credential or JWT was used anywhere in building or testing this — see **Policy contract (not yet created)** below for what still has to be set up by hand before this mode can be turned on against the real service.

### How the production path works

The Manager (`manager/remoteStore.mjs`) authenticates to **Cloudflare's edge**, not to the Admin Worker directly: it sends `CF-Access-Client-Id` / `CF-Access-Client-Secret` headers (the Service Auth credentials of a dedicated service token). Only once Cloudflare's edge accepts those against the Access application's Service Auth policy does it attach a signed `Cf-Access-Jwt-Assertion` header and forward the request on to the Admin Worker — which is the only thing `worker/admin/auth.mjs` ever inspects. The Admin Worker never sees, and does not need, the Client Secret.

### JWT verification (`worker/admin/auth.mjs`)

Uses [`jose`](https://github.com/panva/jose) (see **Dependency** below) rather than hand-rolled JWT crypto. For every request:

1. Only the `Cf-Access-Jwt-Assertion` **header** is read — never a query string, never a cookie. Its mere presence proves nothing by itself.
2. `jose.jwtVerify()` checks, in one call: the RSA signature against the matching JWKS key, `algorithms: ['RS256']` (nothing else is ever accepted — no `none`, no `HS256` confusion), `issuer` (exact match against the configured team domain), `audience` (exact match against the configured AUD tag), `exp`, `nbf` (if present) and a 60-second `clockTolerance`, plus `requiredClaims: iss, aud, exp, iat, sub, common_name` — a token missing any of them, `exp` above all, is rejected (P2.4-C L-05).
3. Extra, explicit checks beyond what `jwtVerify` does on its own: `protectedHeader.alg === 'RS256'` (belt-and-suspenders), `exp` and `iat` are finite numbers, and `iat` is not in the future beyond the same tolerance.
4. **Service identity** (corrected in P2.4-C H-02 against [Cloudflare's application-token reference](https://developers.cloudflare.com/cloudflare-one/identity/authorization-cookie/application-token/)): this Worker exists only for the Manager's service token, never for an interactively-authenticated human. Cloudflare's service-token example carries `"type": "app"`, `"common_name": "<Client ID>"` and `"sub": ""` — `sub` "contains an empty string when authentication was through a service token" — while a user JWT carries the user's id in `sub` and an `email`. So all must hold: `type === "app"`, `common_name ===` the configured `ADMIN_ACCESS_SERVICE_CLIENT_ID`, `sub === ""` exactly, and no `email` claim. (Before P2.4-C the check demanded `sub ===` Client ID, which a real service-token JWT never satisfies.)
5. Any failure — bad signature, wrong `iss`/`aud`, expired, not-yet-valid, unknown `kid`, unreachable JWKS, wrong identity, malformed token — collapses to the same `false` from `authenticate()`. Nothing about which check failed, or the token's own content, is ever surfaced; `handleAdminRequest()` turns it into a generic `401`.

### JWKS (rotation, caching, SSRF)

The JWKS URL is `https://<ADMIN_ACCESS_TEAM_DOMAIN>/cdn-cgi/access/certs` — built **only** from the trusted, operator-supplied `ADMIN_ACCESS_TEAM_DOMAIN` config value, never from the JWT's own `iss` or any other request-controlled value, which is what rules out SSRF via a forged issuer. Fetching, caching and rotation are handled by `jose.createRemoteJWKSet()`, and since P2.4-C (M-05) **one resolver per trusted JWKS URL is reused across requests** in an isolate (`getJwksResolver()`, bounded to 8 entries) instead of a cold resolver per request, so the key cache actually serves later requests: an unrecognized `kid` (e.g. after Cloudflare rotates its signing keys) triggers a refetch automatically — bounded by a cooldown (default 30s) so a flood of bad `kid`s cannot turn into a JWKS request flood — and the fetch itself has a timeout (default 5s). A JWKS that cannot be fetched at all makes verification throw, caught and turned into `false` — fail closed, never "treat as valid because we couldn't check."

### Config (`ADMIN_AUTH_MODE=cloudflare-access`)

| Var | Purpose |
|---|---|
| `ADMIN_ACCESS_TEAM_DOMAIN` | e.g. `<team>.cloudflareaccess.com` — trusted, operator-supplied; both the JWT `iss` and the JWKS URL derive from it |
| `ADMIN_ACCESS_AUD` | the Access application's AUD tag (64 lowercase hex chars) |
| `ADMIN_ACCESS_SERVICE_CLIENT_ID` | the Manager's service token Client ID (`<id>.access`), checked against `common_name` (with `sub` required to be `""`) |

Missing or malformed values for any of the three fail closed at authenticator construction (`admin_auth_unconfigured` → `503`), the same as an unset or unknown `ADMIN_AUTH_MODE` — a half-configured production mode never silently falls back to a bare `401` that would suggest the mode itself is working.

### dev-token is now explicitly barred from a production configuration

`createAdminAuthenticator()` refuses to build a `dev-token` authenticator at all — fail closed, before any request is seen — when `ADMIN_ENV` is explicitly `"production"`. This is a separate, explicit, trusted config flag: the existing per-request loopback-host + no-`Origin` check inside `dev-token` mode is still there as defense in depth, but it is no longer the *only* thing standing between `dev-token` and a production deployment.

### Manager backend (`manager/backend.mjs`, `manager/remoteStore.mjs`)

New explicit `MANAGER_BACKEND=access` mode, alongside the unchanged `local` (default) and `do` (dev-token) modes:

| Var | Purpose |
|---|---|
| `MANAGER_ADMIN_URL` | must be `https://` — **no loopback exception** in this mode, unlike `do` |
| `MANAGER_ADMIN_CLIENT_ID_FILE` | file outside the repo holding the service token Client ID |
| `MANAGER_ADMIN_CLIENT_SECRET_FILE` | file outside the repo holding the service token Client Secret — either documented format: current `cfast_` + 40 alphanumeric + 8-character checksum, or legacy 64-character hex ([service tokens](https://developers.cloudflare.com/cloudflare-one/identity/service-tokens/); P2.4-C H-03) |

Both credential files follow the same rule as the existing `MANAGER_ADMIN_TOKEN_FILE`: never a CLI argument, never embedded in the page, never logged, read once at startup. `createRemoteAdminStore()` now accepts either `token` (dev-token Bearer header) or `serviceCredentials: { clientId, clientSecret }` (the two `CF-Access-*` headers) — exactly one per instance, picked by `resolveManagerBackend()` — so the dev-token Bearer header and the Access service-token headers are mutually exclusive on the wire, and the browser-facing Manager page and every `/api/*` response are unaffected: the existing owner-token + Host + Origin defense for the *browser → Manager* leg is untouched, and the Cloudflare Access credentials never flow anywhere except the single outbound call to the configured HTTPS Admin endpoint.

### Dependency: `jose@6.2.13`

Added as a pinned, exact-version runtime dependency (`package.json`/`package-lock.json`). Rationale: JWT/JWKS signature verification is exactly the kind of cryptographic code this project's own conventions (and this ticket) say not to hand-roll when a vetted library exists. `jose` is zero-dependency, built on the standard Web Crypto API (so it runs unchanged on Cloudflare Workers and under local Node ≥ 19), and is the library used in Cloudflare's own published Access JWT verification examples. `npm audit` after adding it still reports exactly the same 3 pre-existing findings, all transitive through `wrangler`/`miniflare`/`undici` in the dev toolchain (see **Known limitations**) — `jose` itself introduces none.

### Policy contract (not yet created)

No Cloudflare Access application, Service Auth policy or service token was created. Whoever wires this up for real needs, on the Cloudflare dashboard, an application that is:

- a **separate** Access application in front of the Admin Worker's route (never the same application as any end-user-facing Atlas route);
- gated by a **Service Auth policy** that allows **only** the one service token minted for this Manager instance — by its Client ID, not by a broader group/email rule;
- **no public "Allow" policy** of any kind on this application (no email domain, no "everyone", no bypass rule);
- `workers_dev` disabled and preview URLs disabled for the Admin Worker itself (already true in `wrangler.admin.jsonc`, unrelated to Access but load-bearing for the same "no accidental public surface" goal).

This repo must not assume a dashboard already matches this contract — `ADMIN_ACCESS_TEAM_DOMAIN`/`AUD`/`SERVICE_CLIENT_ID` are operator-supplied precisely because that configuration lives outside the repo and outside this change.

### Tests

`tests/access-v2-admin-auth.test.mjs` (new, also in `npm test` via `npm run test:admin-auth`): a locally-generated RSA key pair and a fake JWKS endpoint (injected `fetchImpl`, never real network) exercise every one of the 20 P2.4-B2 scenarios — correct JWT accepted; missing JWT, bad signature, wrong issuer/audience, expired, future-`nbf`, unsupported algorithm, unknown `kid`, unreachable JWKS, wrong/forged service identity and an ordinary user JWT all rejected; signing-key rotation picks up a brand-new key via the automatic kid-miss refetch without restarting anything; missing/malformed production config and `dev-token` in a `production` config both fail closed at construction; the existing `dev-token` mode still authenticates correctly; and an unauthorized `cloudflare-access` request is proven to never reach `route()` (a fake Durable Object namespace throws if touched at all). `tests/manager.test.mjs` gained the Manager-side half: `access` mode sends the two `CF-Access-*` headers (never the dev-token Bearer header) only to the configured HTTPS endpoint, rejects a non-HTTPS URL or missing/malformed credential files, and the credentials never appear in the Manager's page, any `/api/*` response, or the backend label. One existing test (`tests/access-v2-admin.test.mjs` test 12) had its `cloudflare-access` expectation corrected from the old stub's hardcoded `401` to the now-correct `503` for a config missing `ADMIN_ACCESS_*`, plus a new assertion that a *fully configured* `cloudflare-access` mode answers `401` to a request with no JWT at all.

## P2.4-B3 — Rate limiting (local only)

Closes audit finding M-03: unbounded login attempts against the v2 gateway and unbounded authentication/mutation attempts against the Admin Worker. No Cloudflare Rate Limiting resource was created; `namespace_id` in `wrangler.v2.jsonc`/`wrangler.admin.jsonc` is a local placeholder label, not a real Cloudflare-issued id — same "never deployed" posture as the rest of both files.

### The primitive

Cloudflare's native **Workers Rate Limiting binding** — a `ratelimits` entry in wrangler config, exposing `env.<NAME>.limit({ key }) => Promise<{ success: boolean }>`. `limit`/`period` are **not** per-call parameters: they are fixed once, by the binding's own `simple: { limit, period }` block in wrangler config, at binding-creation time (`period` fixed to 10 or 60 seconds). This was checked against Wrangler's own config validator (`validateRateLimitBinding`) rather than assumed from the local emulator's behavior — Miniflare's `Ratelimit` class happens to also *accept* (and default from) `limit`/`period` passed per call, which is local-emulator leniency, not the documented production contract; `worker/rateLimit.mjs`'s `checkRateLimit()` calls `binding.limit({ key })` only, matching the real contract, and a unit test (`tests/rate-limit.test.mjs`) asserts the call never carries anything else. This is **not** a Workers KV counter and **not** a process-local counter: in production the binding is Cloudflare's own distributed rate limiter; locally it is a real (if ephemeral) `RateLimiterObject` Durable Object — SQLite-backed, wall-clock-epoch windowed, swept on rollover — that the test harness already runs elsewhere in this repo, so the feature is exercised end to end, deterministically, without any Cloudflare account.

v0.1's own `worker/rateLimit.mjs` already sketched exactly this shape (`CloudflareRateLimiter`, written but "not exercised" back then) for its optional, non-fail-closed `env.AUTH_LOGIN_LIMITER` hookup in `worker/handler.mjs` — untouched by this pass. P2.4-B3 adds a separate, stricter pair of exports to the same file (`checkRateLimit`, `hashedIpKey`) for the v2 gateway and Admin Worker, which have a harder requirement: fail closed once enforced, not just "skip if unconfigured."

### `worker/rateLimit.mjs` — `checkRateLimit()` / `hashedIpKey()`

`checkRateLimit({ mode, binding, key, period })` is a no-op pass-through (`{ allowed: true }`) unless `mode === 'enforced'` — local/dev deployments never set this and keep working exactly as before. Once enforced: a missing/invalid binding, key or period is `{ allowed: false, reason: 'unconfigured' }`; the binding call throwing is `{ allowed: false, reason: 'unavailable' }`; a genuine `{ success: false }` (or any other non-`true` shape) is `{ allowed: false, reason: 'limited', retryAfterSeconds: period }`. `period` here is caller-supplied only to compute `Retry-After` and to sanity-check it is 10 or 60 — it is never sent to the binding (see above). Callers map `'unconfigured'`/`'unavailable'` to the same `503` they already use for other infrastructure failures, and `'limited'` to `429` with `Retry-After` set to the window itself (the binding doesn't expose exactly when a bucket clears, but the window is guaranteed to have rolled over by then, so it never understates the wait).

`hashedIpKey(request, salt, scope)` builds the key for IP-scoped limiters: `${scope}:` + a salted SHA-256 of `salt:scope:cf-connecting-ip`, truncated. The salt is required (≥ 32 chars) and never logged — an unsalted hash of an IPv4 address is brute-forceable in seconds, so salting is the only thing standing between "a hash" and "effectively the raw IP." `scope` keeps unrelated limiters' keyspaces apart (gateway login vs. Admin auth-attempts) even though both are IP-keyed. Neither the raw IP nor the salt is ever stored by this code — the binding's own storage is itself transient, swept every window rollover — satisfying "no permanent IP storage" without needing any extra bookkeeping. **The IP is used only to bucket request *frequency* — it is never treated as a user identity**, and none of this rate limiting is a substitute for, or input into, authentication.

### Gateway (`worker/v2/gateway.mjs`)

`POST /auth/login`, right after the existing same-Origin check and before the bounded body read: `GATEWAY_RATE_LIMIT_MODE=enforced` + `LOGIN_RATE_LIMITER` binding + `RATE_LIMIT_IP_SALT` secret, keyed by `hashedIpKey(request, salt, 'login')`. `limit: 10, period: 60` is declared once, in `wrangler.v2.jsonc`'s `ratelimits[].simple` (dev default, not an approved production policy); the matching exported JS constants (`LOGIN_RATE_LIMIT`, `LOGIN_RATE_PERIOD_SECONDS`) exist only for `Retry-After` and for a test (`tests/rate-limit.test.mjs`) that asserts the two stay in sync, since nothing at runtime keeps them that way automatically. Exceeded → `429 {"error":"rate_limited"}` with `Retry-After: 60`; misconfigured/unreachable while enforced → `503 {"error":"unavailable"}`, same shape as every other gateway infrastructure failure. The session gate for every other route is completely untouched.

**`GATEWAY_ENV=production` makes enforcement mandatory**: if set and `GATEWAY_RATE_LIMIT_MODE` is anything other than `"enforced"` (including unset — local dev's default), the gateway fails closed on `POST /auth/login` before touching anything else, the same way a missing routing secret does. Outside production, "no rate-limit mode set" stays a legitimate, working configuration — this flag only raises the floor for a deployment that has explicitly identified itself as production; it does not change local/dev defaults.

### Admin Worker (`worker/admin/handler.mjs`)

Two independent scopes, both no-ops unless `ADMIN_RATE_LIMIT_MODE=enforced`:

- **`ADMIN_AUTH_RATE_LIMITER`** throttles authentication *attempts* — checked in `handleAdminRequest()` before `authenticator.authenticate()` ever runs, for every method and path, win or lose. Keyed by `hashedIpKey(request, salt, 'admin_auth')`. This bounds the cost of repeated auth attempts (JWT verification, a possible JWKS refetch on an unrecognized `kid`, or just the dev-token hash compare) regardless of whether any of them would have succeeded.
- **`ADMIN_MUTATION_RATE_LIMITER`** throttles the DO-mutating routes only — user creation and every `POST /admin/users/:id/*` action — checked in `route()`, after authentication, before the body is even read. Keyed by one **fixed** scope string (`'admin_mutations'`), not by caller: there is exactly one legitimate caller for this Worker (the Manager's service identity), so the thing worth bounding is total mutation volume, not any one caller's share of it. `GET` routes (listing, per-user state) are never subject to this limiter.

Both limits (`30`/`60` and `20`/`60`) are declared once in `wrangler.admin.jsonc`'s `ratelimits[].simple`; the exported JS constants (`ADMIN_AUTH_RATE_LIMIT`, `ADMIN_MUTATION_RATE_LIMIT`, `ADMIN_RATE_PERIOD_SECONDS`) exist for `Retry-After` and the same config-parity test as the gateway's. Both `RATE_LIMIT_IP_SALT` (shared name, independently configured per Worker's own secret store) and the two bindings fail closed the same way as the gateway's. **`ADMIN_ENV=production` makes enforcement mandatory** the same way as the gateway's `GATEWAY_ENV` — reusing the exact flag P2.4-B2 already uses to forbid `dev-token` mode in production, so one flag now governs both "no weak auth mode" and "no silently-disabled rate limiting" for a production-flagged deployment. Everything from P2.4-B2 is otherwise untouched: JWT signature verification, issuer/audience checks, service identity checks, the HTTPS/Access production boundary and its fail-closed behavior are unmodified — rate limiting is layered in front of and after authentication, never a substitute for it (being under the rate limit is not being authenticated, and vice versa).

### Limitations (the Workers Rate Limiting binding specifically)

- **Approximate, per-location, not a strict global quota.** The binding's own documentation describes it as an approximate rate limiter: counts are tracked per Cloudflare location/colo rather than perfectly synchronized globally in real time, so a caller hitting multiple edge locations in the same window can see a somewhat higher effective ceiling than the configured `limit` before being blocked everywhere. This is appropriate for abuse mitigation (the goal here — bounding brute-force and runaway/accidental load) and is explicitly **not** a strict, exactly-enforced global quota; nothing in this repo claims otherwise.
- **IP is a frequency bucket, not an identity.** `hashedIpKey()` exists only to decide "how often has *something at this address* called recently" — it is never used to authenticate, authorize, or attribute a request to a specific person, and the gateway's session/Access identity logic is completely independent of it.
- **Shared IP / NAT risk.** Multiple genuine users behind the same NAT, corporate proxy, or carrier-grade NAT share one rate-limit bucket. A burst of legitimate traffic from such a network can trip the limiter for everyone behind it; this is a known, accepted trade-off of IP-keyed rate limiting, not a bug, and is one more reason this mechanism is not used for anything resembling identity or authorization decisions.

### Tests

`tests/rate-limit.test.mjs`: pure unit tests of `checkRateLimit()`/`hashedIpKey()` against a fake binding — no wrangler harness, no network — covering the documented call contract (`{ key }` only), the pass-through-when-not-enforced case, every fail-closed branch (missing binding, missing/empty key, invalid period, the binding call throwing, an ambiguous/malformed response), the within-limit and over-limit/`Retry-After` cases, that the JS-side limit/period constants match both wrangler configs, and `hashedIpKey`'s determinism, scope separation, and refusal to ever embed the raw IP or salt in its output. `tests/access-v2-gateway.test.mjs` and `tests/access-v2-admin.test.mjs` each gained end-to-end tests against the real local `ratelimits` binding (Wrangler's local runtime, the same `RateLimiterObject`): unenforced mode is proven unaffected (every pre-existing test in both files already ran this way), enforced mode allows exactly the configured number of attempts per IP/scope and `429`s beyond it with the right `Retry-After`, different IPs/scopes don't share a bucket, reads are never mutation-rate-limited, a normal create → revoke-session flow is proven correct *while still under the limit* (not just that denial works), authentication remains mandatory even when the rate limit is satisfied, `*_ENV=production` is proven to reject a disabled or enforced-but-unconfigured limiter (and to leave a correctly-configured one working), and no response ever contains the salt, an IP, or the admin token.

## P2.4-B4 — Recoverable user creation (M-04, local only)

Creating a user touches two Durable Objects (registry, then the user's `AccessUser`) with no transaction spanning both — deliberately: none is built. Instead every partial outcome is visible, explicit and recoverable, and none can grant access or mint a second key.

### State model — unchanged: `pending` → `ready`

- `pending`: reserved in the registry; the `AccessUser` object may or may not exist yet. `ready`: the object exists and the registry confirmed it.
- `pending → ready` only through `completeReady()`, which flips the state **and** closes that creation's audit row in one registry transaction — "ready but audit missing" cannot exist for creation.
- Audit rows are opened as `started` before the operation they record and closed afterwards. `started` = outcome never confirmed; reconcile records it as `unconfirmed` (never deleted; a late close still overwrites it).
- No new states. The only schema change is B4-F01's additive registry v2 (below); `users.state` and `audit.outcome` carry the rest.

### Invariants

1. The same `requestId` never creates a second user (registry `request_id` is unique; retries reuse the row).
2. No second active key by accident: `AccessUser.init` mints only into an empty object; a retry or recovery of an existing object answers `409 already_created` + `recovery: "replace_key_required"`; replacing is always an explicit OWNER `replace-key` (with `expectedKeyVersion`).
3. Pending users are listed (`GET /admin/users` `registryState`, `GET /admin/recovery`, Manager `GET /api/recovery`, `registryState` in `/api/state`).
4–5. The registry never authorises: login and sessions are decided only by `AccessUser`. A registry row alone grants nothing; a delivered key works even while its registry row is still `pending`.
6. Raw keys are never stored; once `init` succeeded, its raw key is always delivered in that response, even if the registry step afterwards fails (`registryState: "unconfirmed"`, `recovery: "reconcile_required"`).
7. Reconcile is idempotent: it only moves `pending → ready` for users whose object exists, marks `started` audit rows `unconfirmed`, and never initialises an object or mints a key.

### The four broken cases

| Case | What the caller gets | What fixes it |
| --- | --- | --- |
| A. reserved, object not initialised | `503` (generic, or `creation_incomplete` + `userId` if `init` was ambiguous) | retry with the same `requestId`, or `POST /admin/recovery/:id/complete` (raw key once) |
| B. object initialised, registry `pending` | `201` with the raw key and `registryState: "unconfirmed"` — or, if `init`'s own reply was lost, `503 creation_incomplete` and the key is gone | reconcile; if the key was lost, explicit `replace-key` |
| C. ready, audit write failed | creation: impossible (atomic). Other mutations: success + `audit: "unconfirmed"`; if the audit row cannot even be opened, `503 audit_unavailable` and the operation does **not** run | reconcile classifies the row `unconfirmed` |
| D. succeeded, response lost | retry with the same `requestId` → `409 already_created`, `recovery: "replace_key_required"` (no key re-sent, none minted) | explicit `replace-key` if the key never arrived |

A **different** `requestId` is, by definition, a new creation and makes a second user. The Manager therefore generates one `requestId` per click and, on a lost response or a `503`, retries **that same** `requestId` once (`manager/remoteStore.mjs`).

### Key TTL policy across recovery (B4-F01)

The create request's key policy is recorded by its first attempt and governs every later attempt, so recovery can never turn a time-limited key into an open-ended one.

- Registry schema **v2** (additive, versioned): `users.key_policy` (`none` | `ttl`; `NULL` = row predates v2) and `users.key_expires_at` (absolute deadline fixed at request time). A v1 registry is migrated on start in one transaction; every existing row is kept and reads as policy `unknown`. Metadata only — no key, digest or token.
- `keyTtlSeconds` absent or `null` → explicit `none` (no expiry, the existing semantics). A positive integer → `ttl`. Anything else → `400 invalid_ttl` before anything is reserved (previously a malformed value silently meant "no expiry").
- Create, same-`requestId` retry and `complete` mint the key with the **original absolute deadline** recorded in the registry (`key_expires_at`), passed to `AccessUser.init` as an exact `keyExpiresAt` with millisecond precision — never a recomputed or rounded "seconds left", and never later than the first request asked for, so recovery cannot extend access. `AccessUser` re-checks the deadline against a clock read inside its own transaction; deadline passed → `409 key_ttl_elapsed`, no key.
- Policy `unknown` (pre-v2 pending rows) is never guessed: `complete` and same-`requestId` retries answer `409 key_policy_unknown` until the OWNER sends an explicit decision — `{ "keyPolicy": "none" }` or `{ "keyPolicy": "ttl", "keyTtlSeconds": N }` (Manager: same body on `POST /api/recovery/:id/complete`). A known policy cannot be overridden (`409 key_policy_fixed`).
- `GET /admin/recovery` and Manager `GET /api/recovery` show `keyPolicy` and `keyDeadline` per pending user.

### OWNER operations (Admin API, all behind admin auth; POSTs also behind the mutation rate limit)

- `GET /admin/recovery` — pending users (`accessUser: initialized | not_initialized`, live `keyStatus`, suggested next step) and unconfirmed audit rows.
- `POST /admin/recovery/reconcile` — idempotent finish of everything that can be finished without a key.
- `POST /admin/recovery/:id/complete` — for a `pending` user only: initialises a never-initialised object (raw key once, under the recorded key policy — see B4-F01), or confirms an existing one (`409 already_created`). `409 already_ready` once done.
- Replacement of a lost key: the existing `POST /admin/users/:id/replace-key`.
- Manager (DO mode): `GET /api/recovery`, `POST /api/recovery/reconcile`, `POST /api/recovery/:id/complete` (owner-token + Origin as every `/api/*`). Local JSON mode answers `404 not_supported` — its create is a single atomic write.

### Tests

`npm run test:recovery` (`tests/access-v2-recovery.test.mjs`, in `npm test`): failures injected after reserve, after `init`, before/after `completeReady`, at audit open/close, and after a successful response; plus same/different `requestId`, five concurrent completes, repeated reconcile, explicit replacement, pending visibility, registry-only forgery, login and revoke after recovery, no secrets in registry rows, recovery views or runtime logs; and for B4-F01: TTL kept (never extended) through complete and retry, elapsed deadline → no key, explicit no-expiry kept, malformed TTL rejected, and a real v1 → v2 registry migration with legacy rows that need an explicit OWNER decision.

## P2.4-C M-06 — Replace key never extends access

Policy (adopted for P2.4-C): **a replacement never outlives the key it replaces.**

1. Previous key unlimited → the new key is unlimited.
2. Previous key with an `expiresAt` → the new key gets the **same absolute deadline** (exact milliseconds), not "the same duration from now".
3. Deadline already passed → `replace-key` is refused: Admin API `409 {"error":"key_expired","recovery":"extension_requires_explicit_owner_action"}`, Manager `409 {"error":"key_expired"}`. Nothing is minted or revoked and `keyVersion` is unchanged.
4. Extending a lifetime would need a separate explicit OWNER action, which does not exist yet; the Admin API accepts no TTL on replace.
5. A time-limited key is never turned into an unlimited one. (The DO-level `ttlSeconds` option, not exposed by the Admin API, can only shorten.)

Where it is enforced: inside `AccessUser.replaceKey()`'s single `transactionSync()` — the `expectedKeyVersion` compare-and-swap, the read of the newest key's `expires_at`, the deadline check and the insert happen together, so of concurrent replacements exactly one wins (others `version_conflict`) and no second live key appears. The clock used for that deadline check is read inside the same synchronous transaction callback (P2.4-C-FINAL F02), so time spent on the async work before it can never let a just-expired key be replaced; the same holds for `init()`. The local JSON store (`worker/v2/store.mjs`) applies the same rules under its Mutex — including the `expectedKeyVersion` compare-and-swap since P2.4-C-FINAL F01 (`version_required` / `version_conflict`; records written before it derive their version from their key count) — and before M-06 it re-applied the store's default TTL as a fresh window from the moment of replacement.

Related fix: `AccessUser.init()` now also takes an exact `keyExpiresAt` (absolute ms). The Admin Worker passes the registry's recorded deadline that way on create, same-`requestId` retry and recovery-complete, instead of a rounded-down "seconds left" (B4-F01), which had shortened every limited key by up to a second and made a 1-second TTL fail at creation. The deadline is re-checked inside the init transaction.

Tests: `tests/access-v2-do.test.mjs` (exact deadline in SQLite across repeated replacements, unlimited stays unlimited, expired refused without side effects, concurrency, explicit TTL only shortens), `tests/access-v2-admin.test.mjs` (Admin API end to end incl. old key/session invalid and no secrets; local-mode Manager `409`), `tests/access-v2.test.mjs` (local store).

## P2.5-S0.1 — Isolated staging configuration (local only, not deployed)

Both Wrangler configs gained an `env.staging` section, selected only with `--env staging`. Nothing was deployed and no Cloudflare resource, DNS record, secret or credential exists. The root (production) configuration is unchanged. Runtime authentication logic is unchanged.

### Staging resource map

| Resource | Staging | Isolation from production | Status |
|---|---|---|---|
| Gateway Worker | `vi-atlas-access-v2-staging` (`wrangler.v2.jsonc` → `env.staging`) | separate Worker name | config ready, not deployed |
| Admin Worker | `vi-atlas-access-admin-staging` (`wrangler.admin.jsonc` → `env.staging`) | separate Worker name | config ready, not deployed |
| AccessUser DO (SQLite) | class owned by the staging gateway; `ACCESS_USER` binding restated in `env.staging` | own namespace, because it belongs to a different Worker | created on first deploy |
| AccessRegistry DO (SQLite) | class owned by the staging Admin; `ACCESS_REGISTRY` restated | own namespace | created on first deploy |
| Admin → AccessUser | `ACCESS_USER` with `script_name: "vi-atlas-access-v2-staging"`, no `environment` field | never the production gateway | config ready |
| Rate Limiting | `LOGIN_RATE_LIMITER` 2001, `ADMIN_AUTH_RATE_LIMITER` 2002, `ADMIN_MUTATION_RATE_LIMITER` 2003; same limits as production (10/60, 30/60, 20/60) | a shared `namespace_id` would share counters across Workers | ids not yet checked against the account |
| Static Assets | inherited `assets` (`.site-dist`, `ASSETS`, `run_worker_first: true`) | the Worker runs before every asset | config ready |
| Cloudflare Access application | self-hosted app on `admin-staging.<owner-domain>`, single **Service Auth** policy, no human Allow policy | separate from any production app | not created |
| Service token | one staging token for the Manager, short duration | separate from production | not created |
| Custom Domains | `atlas-staging.<owner-domain>`, `admin-staging.<owner-domain>` (templates only) | separate hostnames | not in config: the OWNER has not chosen a domain |

Staging vars (explicit, non-secret): gateway `GATEWAY_ENV=production`, `GATEWAY_RATE_LIMIT_MODE=enforced`; Admin `ADMIN_ENV=production`, `ADMIN_AUTH_MODE=cloudflare-access`, `ADMIN_RATE_LIMIT_MODE=enforced`. Staging therefore runs the production guards, and `dev-token` is refused even if injected. In S0.1 `workers_dev` and `preview_urls` were `false` in both sections, which left a Custom Domain as the only future way in. **Superseded by P2.5-S0.4:** staging now uses `workers_dev: true` and no domain, while `preview_urls` stays `false`. Version URLs are not generated for Workers that implement a Durable Object anyway. The Custom Domain hostnames and steps below remain the later path, for production or for when a domain exists.

Wrangler environments do **not** inherit bindings, vars, ratelimits or secrets. That is why every binding is restated and why no secret is assumed to carry over from anywhere.

### Required secrets (names only)

| Worker | Name | Kind | Notes |
|---|---|---|---|
| Gateway | `ROUTING_SECRET` | secret, ≥ 32 chars | HMAC routing tag of keys and sessions. Read by `doStore.mjs` and by `AccessUser` itself |
| Gateway | `RATE_LIMIT_IP_SALT` | secret, ≥ 32 chars | salt for the login rate-limit key |
| Admin | `RATE_LIMIT_IP_SALT` | secret, ≥ 32 chars | its own value, independent of the gateway's |
| Admin | `ADMIN_ACCESS_TEAM_DOMAIN` | non-secret var | `<team>.cloudflareaccess.com`; left unset until known |
| Admin | `ADMIN_ACCESS_AUD` | non-secret var | AUD tag of the staging Access application |
| Admin | `ADMIN_ACCESS_SERVICE_CLIENT_ID` | non-secret var | Client ID of the staging service token |

**The Admin Worker needs no `ROUTING_SECRET`.** A Durable Object always runs in the env of the Worker that defines its class. When the Admin calls `AccessUser` through its cross-script binding, the object reads the *staging gateway's* `ROUTING_SECRET`. A copy given to the Admin is never used. `tests/staging-runtime.test.mjs` proves both directions: an Admin-side copy cannot mint a key, and with the secret on the gateway alone the Admin creates a user whose object lives in the gateway's namespace.

Never set for staging: `ADMIN_DEV_TOKEN`.

Manager credentials (`MANAGER_BACKEND=access`, on the OWNER's machine only):

- **Cloudflare Access Client ID** → file named by `MANAGER_ADMIN_CLIENT_ID_FILE`.
- **Cloudflare Access Client Secret** → file named by `MANAGER_ADMIN_CLIENT_SECRET_FILE`. It is shown once by Cloudflare at creation and goes straight into a password manager or the file.

Both files live outside the repo and never go into git, chat, CLI arguments or logs. `MANAGER_ADMIN_URL` is `https://admin-staging.<owner-domain>`.

While any secret is absent, staging fails closed:

- gateway: every Atlas path and asset → `503`, login → `503`, no cookie;
- Admin: → `503` (missing salt or missing Access vars).

`.gitignore` covers `.env`, `.env.*`, `.dev.vars`, `.dev.vars.*` and `.wrangler/`, while `*.example` templates of those files stay committable.

### Hostnames (templates only; Custom Domain path, not used by S0.4 staging)

Only the templates `atlas-staging.<owner-domain>` and `admin-staging.<owner-domain>` exist. No domain is written into the Wrangler configs, and no DNS record or Custom Domain was created. Once the OWNER chooses a domain, connect them in this order:

1. Confirm the zone is active in the same account and that neither hostname has an existing record or CNAME.
2. Create the staging Access application for `admin-staging.<owner-domain>` with its Service Auth policy **before** the hostname answers. Record its AUD and the service token's Client ID.
3. Add `routes: [{ "pattern": "<hostname>", "custom_domain": true }]` to each `env.staging`, in a reviewed commit. `tests/staging-config.test.mjs` currently asserts no routes, so update it deliberately.
4. Attach `atlas-staging` to the gateway first, then `admin-staging` to the Admin, only after its Access application exists.

### Deployment order (future, P2.5-S1 onward; not executed)

1. **Cloudflare account inspection.** The OWNER confirms the account, 2FA, plan, zone, Zero Trust team domain, existing Workers with these names, free `namespace_id`s and billing alerts.
2. **Isolated staging resources.** Every name and id ends in `-staging` or is in the 2001–2003 range; nothing is shared with production.
3. **Access policy.** Create the staging Access application and Service Auth policy, plus the staging service token.
4. **Worker configuration.** Commit the hostnames into `env.staging` and set the Access vars. `wrangler deploy --dry-run --env staging` must show the staging names and `ACCESS_USER (AccessUser, defined in vi-atlas-access-v2-staging)`.
5. **Safe secrets configuration.** `wrangler secret put` creates **and deploys** a new version, and on a Worker that does not exist yet it offers to create one. So secrets go after the first deploy, with `--env staging`, typed by the OWNER into the prompt. Use `wrangler versions secret put` + `wrangler versions deploy` to stage without going live.
6. **Deployment.** **Gateway first, then Admin.** The Admin's `ACCESS_USER` binding names `vi-atlas-access-v2-staging`, so that Worker and its `AccessUser` class must exist before the Admin is deployed. Before its secrets and hostname exist, the gateway is unreachable and fails closed.
7. **Negative access tests (P2.5-S2).**
   - Admin without, with a forged or with an expired token is refused by Access.
   - A forged `Cf-Access-Jwt-Assertion` is refused.
   - Rate limits return `429`.
   - Atlas assets without a session are denied.
   - Revoked or expired keys, replace-key CAS and TTLs behave as in local tests.
   - Workers Logs contain no keys, sessions, cookies or Client Secret.

### STOP conditions

Stop and do not continue on any of these:

- `script_name` other than `vi-atlas-access-v2-staging`, or any `-staging` name missing in a dry-run;
- staging and production mixed: a shared Worker name, `namespace_id`, secret, Access application, service token or hostname;
- a missing binding (`ACCESS_USER`, `ACCESS_REGISTRY`, `ASSETS`, any rate limiter);
- an open Admin API: an answer other than an Access denial without a valid service token;
- private Atlas assets served without a session;
- no Cloudflare Access application or Service Auth policy in front of `admin-staging`;
- an accidental production deploy. `wrangler deploy` without `--env staging` targets the production names `vi-atlas-access-v2` / `vi-atlas-access-admin`, so every command carries `--env staging`.

### Rollback (described, not executed)

- **Code/config:** `wrangler rollback --env staging` or `wrangler versions deploy` back to the previous version. **This does not roll back Durable Object state.** SQLite data and schema changes (for example registry v2) stay as they are, so schema changes must remain backward compatible.
- **Immediate closure:**
  - revoke the staging service token, or switch its Access policy to block everyone (Admin closed);
  - detach the `atlas-staging` Custom Domain (Atlas unreachable);
  - rotate the gateway's `ROUTING_SECRET`, which invalidates every staging key and session.
- **Full removal:** delete the `*-staging` Workers. This destroys their Durable Object data and is an OWNER decision only.

### Account dependencies — NOT VERIFIED

The Cloudflare account, plan, domain/zone, Zero Trust organisation, existing resources, OWNER permissions, billing and real Access credentials are all **NOT VERIFIED**. No login was performed, by design: an absent Wrangler login is expected in S0.1, not an error.

### Remaining risks

- Cloudflare account not inspected.
- Domain not selected.
- Access app not created.
- Staging secrets not provisioned.
- Deployment without `--env staging` is unsafe: it targets the production Worker names.
- Actual cloud DO isolation not yet verified. It is proven only in the local Wrangler runtime.
- No staging deployment authorized.

### Tests

- `tests/staging-config.test.mjs` (static, 11 tests):
  - names, the critical `script_name`, own DO storage, inherited assets;
  - isolated rate-limit namespaces with production limits, staging vars;
  - no workers.dev, Version URLs, routes or secrets;
  - every guard var explicit, with no guessed Access identifiers;
  - production DO bindings restated, never inherited;
  - no local JSON store;
  - root configuration unchanged.
- `tests/staging-runtime.test.mjs` (both Workers with `env: "staging"` in the local Wrangler runtime, 5 tests):
  - staging names and vars load, with no secrets;
  - fail-closed paths without secrets, and `dev-token` refused;
  - `ROUTING_SECRET` is the gateway's only;
  - the Admin binding writes into the staging gateway's `AccessUser` namespace;
  - assets open only with a session.

## P2.5-S0.4 — Domainless staging on workers.dev + deploy guard (local only, not deployed)

Staging now answers on workers.dev, because the OWNER has no Cloudflare zone yet. Only `env.staging` changed: `workers_dev: true`, `preview_urls: false`. The root (production) configuration keeps `workers_dev: false`, no routes and no vars. No hostname, route or Custom Domain was added. Nothing was deployed. No Cloudflare, Zero Trust, billing or DNS change was made, and no secret was set.

### LOCAL READY vs CLOUD VERIFIED

| Item | LOCAL READY | CLOUD VERIFIED |
|---|---|---|
| `env.staging` with workers.dev on, Version URLs off, root closed | yes (config + `tests/staging-config.test.mjs`) | no |
| Deploy guard: preflight + dry-run for both Workers | yes (`scripts/deploy-staging.mjs`, `tests/deploy-guard.test.mjs`, local dry-runs PASS) | no |
| Admin `ACCESS_USER` → staging gateway only, own DO storage | yes (local runtime) | no: cross-script binding on Cloudflare not yet seen |
| Bootstrap states without secrets fail closed | yes (local runtime) | no |
| Access application + Service Auth in front of the Admin | documented only | no: not created |
| Service-token JWT claims as `auth.mjs` expects (`type: app`, `common_name`, `sub: ""`) | unit-tested against Cloudflare's documented profile | no: first live check in S2 |
| Rate Limiting binding on Workers Free | emulated locally | no: plan availability not documented |

### Hostnames

| Worker | Hostname | In front of it |
|---|---|---|
| Gateway | `vi-atlas-access-v2-staging.<subdomain>.workers.dev` | nothing: public `/login`, everything else behind a DO-checked session |
| Admin | `vi-atlas-access-admin-staging.<subdomain>.workers.dev` | a self-hosted Cloudflare Access application with a single Service Auth policy |

`<subdomain>` is the account's workers.dev subdomain, chosen by the OWNER. It is public, so it should be neutral. workers.dev is on the Public Suffix List, so sibling `*.workers.dev` sites are separate sites and cannot set our `__Host-` cookies.

### Deploy guard (`scripts/deploy-staging.mjs`)

```
node scripts/deploy-staging.mjs <gateway|admin>              # preflight only   (npm run staging:preflight: both)
node scripts/deploy-staging.mjs <gateway|admin> --dry-run    # + local `wrangler deploy --dry-run` (npm run staging:dry-run: both)
node scripts/deploy-staging.mjs <gateway|admin> --deploy --confirm=<exact staging worker name>
```

**Arguments.** No other argument is accepted, and nothing is passed through to Wrangler. The only Wrangler commands it ever runs are `deploy --config <file> --env staging`, with or without `--dry-run --outdir <tmp>`. It runs them with `CLOUDFLARE_ENV=staging`, as an extra layer that never replaces the checks.

**Preflight.** It reads the raw file **and** Wrangler's own resolved `--env staging` view, and STOPs on any of these:

- an environment other than `staging`, or `CLOUDFLARE_ENV` set to anything else;
- a missing `env.staging`, which would mean the root (production) config;
- a Worker name other than the exact `*-staging` name, or a production name;
- `workers_dev` not `true`, or `preview_urls` not `false`;
- any route or Custom Domain, in staging or inherited from the root;
- DO bindings other than the isolated set, a `script_name` pointing at production, or a legacy `environment` field;
- rate limiters other than namespaces 2001 / 2002 / 2003 with the production limits;
- production-guard vars missing or wrong, or `ADMIN_AUTH_MODE` not `cloudflare-access`;
- any dev-token configuration, any secret or Access identifier written as a var, or any unexpected var;
- assets not `.site-dist` behind `run_worker_first: true` (gateway), or any assets (admin);
- any other binding kind, queue or cron.

**`--deploy`.** It also needs the exact staging Worker name in `--confirm`. It runs the dry-run first, which must show for example `env.ACCESS_USER (AccessUser, defined in vi-atlas-access-v2-staging)`, and only then deploys. There is deliberately no npm script for `--deploy`, and the guard never reads, sets or prints a secret.

### Zero Trust onboarding (OWNER, before any deploy)

> **Superseded by P2.5-S1.1** ("Account onboarding" below), which adds 2FA, the workers.dev subdomain and the service token.

1. Zero Trust → choose a team name. The team domain is `<team>.cloudflareaccess.com`, which is public in the JWT issuer and the JWKS URL, so the name should be neutral.
2. Choose the **Free** plan. Cloudflare requires a payment method even for Free ("you will not be charged"), and only the OWNER enters billing data.
3. Check Access settings → **Strict service token authentication**. Organisations created on or after 2026-10-05 have it on, and it cannot be turned off. With it, service-token requests are authorised only by Service Auth policies, failures are `401`/`403` (never a login redirect), and no `CF_Authorization` cookie is issued. The Manager sends the `CF-Access-Client-*` headers on every call, so this is compatible.

### Access application + Service Auth (OWNER; not created)

> **Superseded by P2.5-S1.1** ("Access model" below). The Admin is protected with **Worker-level Access**, not with a self-hosted application named by its workers.dev hostname. The JWT check bullet below stays valid.

- **Service token:** one, staging only, with a short duration (30 days recommended). The Client Secret is shown once and goes straight into the Manager's secret file or a password manager.
- **Access application:** a **self-hosted application** with the domain `vi-atlas-access-admin-staging.<subdomain>.workers.dev`. A hostname application is the documented path that injects `Cf-Access-Jwt-Assertion`, which `auth.mjs` verifies.
- **Policy:** exactly one, action **Service Auth**, include = that service token only. **No Allow policy** of any kind: no emails, no "everyone", no bypass.
- **AUD:** the application's own AUD tag, separate from any future production application.
- **Gateway:** never put behind Access. `/login` must stay public. Do not enable the account-wide "Protect all Workers".
- **JWT check in the Admin Worker:** unchanged from P2.4-B2 / P2.4-C:
  - RS256 against the team JWKS, `iss`/`aud`/`exp`/`iat` checked;
  - `type: app`, `common_name` = Client ID, `sub: ""`, no `email`.

  Even with no Access application in front, nothing but a JWT signed by the team's Access keys for this AUD and this service token is accepted.

### Deployment and secrets order (future S1; not executed)

> **Superseded by P2.5-S1.1** ("Staging order" below): Access is activated after the Admin Worker exists, and every operation is classified by whether it changes live traffic. The reasoning about `secrets.required` below still holds.

`secrets.required` is **not** used. With it, `wrangler deploy` fails while a listed secret is missing on the Worker. On the first deploy that is always the case, and the only ways around it are worse:

- a secrets file on disk;
- `wrangler secret put` on a Worker that does not exist yet, which creates it outside the guard.

Instead the first deploy goes out without secrets, where every path fails closed (verified locally, see below). Secrets are then added as new versions. `secrets.required` can be added later as a regression guard, once every secret exists.

1. **OWNER:** Zero Trust onboarding and the workers.dev subdomain. The hostnames above are now known.
2. **OWNER:** create the staging service token and the Access application + Service Auth policy for the Admin hostname, **before the Admin Worker exists**. If the dashboard insists on an existing Worker, swap with step 6: until step 7 the Admin answers `503` to everything.
3. `npm run staging:dry-run` → PASS for both.
4. **Gateway first:** `node scripts/deploy-staging.mjs gateway --deploy --confirm=vi-atlas-access-v2-staging`. The Admin's `ACCESS_USER` binding needs the staging gateway and its `AccessUser` class to exist.
5. **Gateway secrets**, typed by the OWNER into the prompt:
   - `npx wrangler versions secret put ROUTING_SECRET --config wrangler.v2.jsonc --env staging`
   - the same for `RATE_LIMIT_IP_SALT`
   - then `npx wrangler versions deploy --config wrangler.v2.jsonc --env staging`
6. **Admin:** `node scripts/deploy-staging.mjs admin --deploy --confirm=vi-atlas-access-admin-staging`.
7. **Admin secrets**, as one version:
   - `RATE_LIMIT_IP_SALT`, `ADMIN_ACCESS_TEAM_DOMAIN`, `ADMIN_ACCESS_AUD`, `ADMIN_ACCESS_SERVICE_CLIENT_ID` via `versions secret put … --config wrangler.admin.jsonc --env staging`;
   - then one `versions deploy`.

   The Access identifiers are secrets, not committed vars, and the guard refuses them as vars.
8. **Manager** on the OWNER's machine:
   - `MANAGER_BACKEND=access`;
   - `MANAGER_ADMIN_URL=https://vi-atlas-access-admin-staging.<subdomain>.workers.dev`;
   - Client ID / Client Secret files outside the repo.
9. **S2 live security tests** before any test user is created.

Never run plain `wrangler deploy` or `wrangler secret put` (it deploys immediately) for this project. Every Wrangler command carries `--config <file> --env staging`.

Staging secrets, names only:

| Worker | Secret |
|---|---|
| gateway | `ROUTING_SECRET` |
| gateway | `RATE_LIMIT_IP_SALT` |
| admin | `RATE_LIMIT_IP_SALT` |
| admin | `ADMIN_ACCESS_TEAM_DOMAIN` |
| admin | `ADMIN_ACCESS_AUD` |
| admin | `ADMIN_ACCESS_SERVICE_CLIENT_ID` |
| Manager (local files) | Access Client ID |
| Manager (local files) | Access Client Secret |

No file template is provided on purpose: these values are typed into prompts or stored in the Manager's own files, never in a file next to the config.

### Bootstrap states (verified locally, `tests/staging-runtime.test.mjs`)

| State | Gateway | Admin |
|---|---|---|
| Deployed, no secrets | `GET /login` → `200` (public, no cookie); every private asset → `503`; login → `503`; no user object, no key | every request, including `POST /admin/users`, recovery and replace-key → `503`; registry never touched |
| dev-token injected | — | `503`: `ADMIN_ENV=production` forbids it |
| Admin has `ROUTING_SECRET`, gateway does not | — | cannot mint a key: `AccessUser` runs in the gateway's env |
| Gateway secrets set | Admin-created user lives in the staging gateway's namespace; assets only with a session | — |

### Live security tests (S2, staging only)

- **Admin:**
  - no token, a wrong or expired token, or a forged `Cf-Access-Jwt-Assertion` sent around Access → refused;
  - a valid service token → `200` from the Admin API;
  - an identity-login attempt → refused.
- **Gateway:**
  - `/login` → `200`; assets without a session → denied;
  - wrong keys → `429` after the limit;
  - a revoked or expired key, replace-key CAS, reset device, idle/absolute TTL → as in the local tests.
- **Isolation:**
  - the Admin creates a user only in the staging gateway's `AccessUser`;
  - staging keys are useless anywhere else;
  - no production Worker exists.
- **Logs:** Workers Logs contain no key, session, cookie, salt or Client Secret.

### STOP and rollback

> **Extended by P2.5-S1.1** ("Rollback and emergency STOP" below): blocking access without deleting data, and an ordered emergency STOP procedure.

**STOP:**

- the guard reports STOP;
- the dry-run does not show the staging `ACCESS_USER` origin;
- Wrangler proposes a name without `-staging`;
- the Admin answers anything but an Access refusal without a valid service token;
- private assets are served without a session;
- no Access application or Service Auth policy is in front of the Admin;
- any production Worker appears;
- a secret shows up in output, logs or git;
- an unexpected billing change appears.

**Rollback:**

- **Code and config:** `wrangler rollback` / `wrangler versions deploy`, always with `--config <file> --env staging`. **This does not roll back Durable Object state.**
- **Immediate closure:** revoke the service token, or block in its Access policy; rotate the gateway `ROUTING_SECRET`, which invalidates every staging key and session.
- **Last resort:** set `workers_dev` back to `false` and redeploy through the guard. The guard would refuse that config as it stands, so this is a deliberate, reviewed change.
- **Removal:** deleting the `*-staging` Workers destroys their DO data, and is an OWNER decision only.

### Remaining risks (open after S0.4)

S0.4 is not authorisation for S1.

- **Zero Trust onboarding incomplete:** no team, no plan, no strict-service-token confirmation yet.
- **Cloudflare staging not deployed:** no Worker, DO namespace or workers.dev subdomain exists.
- **Access Service Auth not live-tested:**
  - no Access application or service token exists;
  - the JWT claims on workers.dev are unverified.
- **Rate Limiting on Workers Free not live-tested:** availability on the plan is not documented.
- **Cross-script DO binding not live-tested:** the staging Admin → staging gateway `AccessUser` binding is proven only in the local runtime.
- **Commands outside the deploy guard:** `wrangler versions secret put` and `wrangler versions deploy` run outside it. Each one must carry `--config <file> --env staging` by hand, and plain `wrangler secret put` is never used.
- **Rollback does not revert Durable Object state.**

### Tests

- `tests/deploy-guard.test.mjs` (11):
  - the real configs PASS;
  - a wrong or production Worker name, a production `script_name` or legacy `environment`, missing DO bindings → STOP;
  - an environment other than staging, including `CLOUDFLARE_ENV` → STOP;
  - a missing or re-namespaced rate limiter → STOP;
  - a staging, inherited or single route → STOP;
  - the root config without `env.staging`, workers.dev off, Version URLs on → STOP;
  - dev-token in any form, a secret or Access identifier as a var, a non-production `ADMIN_ENV` → STOP;
  - assets not behind the Worker, an extra binding → STOP;
  - strict CLI arguments and the exact Wrangler commands;
  - the CLI exits non-zero before Wrangler ever starts.
- `tests/staging-config.test.mjs` gained "workers.dev only in staging, root closed".
- `tests/staging-runtime.test.mjs` gained the bootstrap-state test.

## P2.5-S1.1 — Staging runbook correction (documentation only, not deployed)

This corrects the S0.4 runbook against current Cloudflare Workers Access behaviour. No Worker code, Wrangler config, deploy script or test changed. Nothing was deployed, and no Zero Trust, token, secret or billing change was made.

### Account state (P2.5-S1 readiness, read-only, 2026-10-26)

| Item | Observed |
|---|---|
| Plan | Workers **Free**: 100,000 requests/day, 10 ms CPU per request; SQLite Durable Objects included |
| Workers, Pages, Durable Objects | none; so both staging names and rate-limit namespaces 2001–2003 are free |
| workers.dev subdomain | not registered yet |
| Zero Trust | not onboarded: no team, no Access application, no policy, no service token |
| Members | one; the 2FA column shows "—" |

### Access model

Cloudflare supports two ways to put Access in front of a Worker ([Cloudflare Access for Workers](https://developers.cloudflare.com/workers/configuration/cloudflare-access/)):

| | A. Worker-level Access (**recommended for the Admin**) | B. Hostname-based Access application |
|---|---|---|
| Where | Workers & Pages → the Worker → **Access** → "Protect this Worker behind Access" | Zero Trust → Access → Applications, for one specific URL |
| Covers | every hostname of that Worker: workers.dev, previews, any later route or Custom Domain | only the hostname (or path) it names; workers.dev hostnames are among the URLs it can cover |
| Needs | Zero Trust onboarded and the Worker already deployed | Zero Trust onboarded |
| Why or why not here | protection follows the Worker, so a later Custom Domain cannot appear unprotected | a second hostname added later would be open until it gets its own application |

A hostname-based application does **not** always need a custom domain: the Workers Access docs list workers.dev hostnames among the URLs it covers. Method B stays documented as an alternative; if it is ever used, confirm the exact dashboard flow for a workers.dev hostname live first.

Rules for the Admin staging Worker (`vi-atlas-access-admin-staging`), whichever method is used:

- **Scope: All traffic.** Not "Previews only". Preview URLs are off anyway (`preview_urls: false`).
- **Exactly one policy: Service Auth**, include = the one staging service token.
- **No human Allow and no Bypass policy.** When Worker-level Access is enabled, the built-in choices are human Allow rules ("Cloudflare account", "Email domain"). Replace that policy in Zero Trust with the Service Auth policy, and keep no Allow or Bypass rule at all. The Admin refuses human JWTs anyway (`type: app`, `sub: ""`, no `email`), but that is the second line, not the first.
- **No account-wide Worker protection.** Never enable "Protect all Workers" in the Workers & Pages overview: it would put the Gateway behind Access too.
- **Gateway: never behind Access.** `/login` on `vi-atlas-access-v2-staging.<subdomain>.workers.dev` stays public; the Gateway's own session check guards everything else.

### JWT

- Worker-level Access adds the application token in the **`Cf-Access-Jwt-Assertion`** request header. Cloudflare's own guidance is to validate it (with `jose`) against the team domain and the AUD tag, both shown when Access is enabled ([changelog, 2025-10-03](https://developers.cloudflare.com/changelog/post/2025-10-03-one-click-access-for-workers/)).
- The Admin Worker's verification stays exactly as in P2.4-B2 / P2.4-C (`worker/admin/auth.mjs`): header only, RS256 against the team JWKS, `iss`/`aud`/`exp`/`iat`, `type === "app"`, `common_name ===` the service token Client ID, `sub === ""`, no `email`. That profile matches Cloudflare's [application token reference](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/application-token/): for a service token, `common_name` is the Client ID and `sub` "contains an empty string".
- The Admin does not use `ctx.access`. It is not needed, and the Workers docs note it is not passed through service bindings or RPC.
- **Mandatory live check (S2):**
  - a valid service token through Access → `200` from the Admin API, which proves the header is present and every claim matches;
  - no token, a wrong token or a forged header → refused.

  If a valid token gets the Admin's `401`, **STOP**. Never relax a claim check to make it pass. Record only claim *names* and the outcome, never a token value.

### Account onboarding (OWNER)

All of these change the account, so the OWNER does them, in this order:

1. **2FA.** The members page showed "—" in the 2FA column. Confirm the status in the profile and turn two-factor authentication on before anything else.
2. **Zero Trust onboarding on the Free plan.** Cloudflare requires payment details even for Free (not charged); **only the OWNER enters them** ([getting started FAQ](https://developers.cloudflare.com/cloudflare-one/faq/getting-started-faq/)).
3. **Neutral team name.** It becomes `<team>.cloudflareaccess.com`, public in the JWT issuer and the JWKS URL. A changed name becomes free for other accounts; a deleted organisation's name stays reserved.
4. **workers.dev subdomain.** Neutral: it is public in every staging URL.
5. **Strict service token authentication** (Access settings). Organisations created **on or after 2026-10-05** have it on by default and cannot turn it off; older ones can and should turn it on. With it, service-token requests are authorised only by Service Auth policies, failures are `401`/`403` instead of a login redirect, and no `CF_Authorization` cookie is issued ([changelog, 2026-10-02](https://developers.cloudflare.com/changelog/post/2026-10-02-strict-service-token-authentication/)). The Manager sends `CF-Access-Client-Id`/`-Secret` on every call, so it is compatible.
6. **One staging service token.** Set a 30-day duration (custom durations go through **Edit**). The Client Secret is shown **only once** ([service tokens](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)), so it goes straight into a password manager or the Manager's secret file. Never chat, git, CLI arguments or logs.

### Rate limiting

- The Workers Rate Limiting binding counts **per Cloudflare location** and is not a global, exact threshold: a burst can get more successes than `limit` before `429`s start ([Rate Limiting binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/)). `period: 60` is valid; `namespace_id` must be unique in the account.
- **Free-plan compatibility is unverified** until staging: the plan page and the binding docs do not mention the plan.
- S2 records the actual behaviour without treating it as a guarantee:
  - attempts until the first `429`, from one client location;
  - the response of a limited request;
  - the time until requests pass again;
  - that a different location may count separately.

  A test asserts "`429` appears and blocks further attempts", not an exact count.

### Safe deploy: what each operation changes

| Operation | Command (always `--config <file> --env staging`) | Live traffic changes? |
|---|---|---|
| Worker upload | `wrangler versions upload` (not used by the guard) | **no**: a version exists but is not deployed |
| Live deployment | `node scripts/deploy-staging.mjs <target> --deploy --confirm=<name>` → `wrangler deploy` | **yes, immediately**. The first deploy creates the Worker and its Durable Object classes |
| Secret version creation | `wrangler versions secret put <NAME>` | **no**: creates a new version only. After each one, confirm in the dashboard (Deployments) that the active version did not change |
| Secret version deployment | `wrangler versions deploy` | **yes**: the chosen version goes live |
| Access policy activation | dashboard (Worker → Access; Zero Trust → policies) | **yes, immediately**, for every hostname of that Worker, independent of Worker versions |
| ~~Plain secret~~ | `wrangler secret put` | **yes**: "creates a new version of the Worker and deploys it immediately" ([Workers commands](https://developers.cloudflare.com/workers/wrangler/commands/workers/)). **Never used**, and never as a supposedly non-deploying step |

### Staging order (revised; not executed)

0. **OWNER onboarding** 1–6 above.
1. `npm run staging:dry-run` → PASS for both Workers.
2. **Gateway live deployment**: `--deploy --confirm=vi-atlas-access-v2-staging`. Without secrets: `/login` `200`, every asset and login `503`.
3. **Gateway secret versions**: `ROUTING_SECRET`, `RATE_LIMIT_IP_SALT` (two `versions secret put`), then **one** `versions deploy`.
4. **Admin live deployment**: `--deploy --confirm=vi-atlas-access-admin-staging`. Without its salt and Access identifiers it answers `503` to everything and never touches the registry (verified locally). It is public on workers.dev only during the window until step 5.
5. **Access activation** (method A) on the Admin: All traffic; replace any built-in human policy with the single Service Auth policy, before step 7. Record the AUD and the team domain shown.
6. **Access check:** no token → Access `401`/`403`; valid token → the Admin's `503` (still unconfigured).
7. **Admin secret versions**: `RATE_LIMIT_IP_SALT`, `ADMIN_ACCESS_TEAM_DOMAIN`, `ADMIN_ACCESS_AUD`, `ADMIN_ACCESS_SERVICE_CLIENT_ID`, then **one** `versions deploy`.
8. **Manager** on the OWNER's machine: `MANAGER_BACKEND=access`, `MANAGER_ADMIN_URL=https://vi-atlas-access-admin-staging.<subdomain>.workers.dev`, credential files outside the repo.
9. **S2 live security tests**, before any user exists.
10. First test user (time-limited key), first key delivered by hand, first login, then revoke and replace tests.

### Rollback and emergency STOP

- **A version rollback changes code only.** `wrangler rollback` / `wrangler versions deploy` (with `--config <file> --env staging`) switch the active version. "Resources connected to your Worker will not be changed during a rollback" ([rollbacks](https://developers.cloudflare.com/workers/configuration/versions-and-deployments/rollbacks/)): **Durable Object storage is not rolled back**, and a rollback across a Durable Object class lifecycle change (`exports`) is refused. Older code must cope with the current data.
- **Deleting Workers or resources is not a rollback.** Deleting a `*-staging` Worker destroys its Durable Object data (users, registry). It is an OWNER decision, never part of incident response.
- **Access can be blocked without deleting stored data:**
  - Admin: revoke the staging service token, or change its policy to block. Access then refuses every request; the registry and users stay intact.
  - Gateway: disable its workers.dev route in the dashboard (Worker → Settings → Domains & Routes). Atlas becomes unreachable and the data stays. This drifts from the config (`workers_dev: true`) and must be reconciled in a reviewed change.
  - All keys and sessions: rotate the Gateway's `ROUTING_SECRET` (new secret version + deploy). The data stays, but every issued key becomes unusable for good.

**Emergency STOP procedure** (defined, not run):

1. **Freeze:** no further deploy, secret or policy command. Note the time and what was observed, without secret values.
2. **Close the Admin:** Zero Trust → Service credentials → revoke the staging service token.
3. **Close the Gateway:** disable its workers.dev route.
4. **If a key, session or secret may have leaked:** rotate `ROUTING_SECRET` (and `RATE_LIMIT_IP_SALT`) through secret versions plus one deploy.
5. **Delete nothing:** no Worker, Durable Object or Zero Trust organisation.
6. **Report to FRIDAY** with the evidence; resume only with a new authorisation.

### Open questions (S1.1)

- The exact dashboard step for replacing the built-in human policy with Service Auth on a Worker-level Access application: verify live, before any Admin secret exists.
- Service-token JWT claims behind Worker-level Access on workers.dev: unverified until S2.
- Rate Limiting on Workers Free: unverified until S2.
- CPU per request against the Free 10 ms limit: the Workers use only SHA-256, HMAC and RS256 verification, but this is unmeasured until S2.
- `wrangler versions secret put` not deploying is implied by Cloudflare's commands reference, not stated outright. Check the active deployment after each one.
- The comment in `wrangler.admin.jsonc` still says "self-hosted Cloudflare Access application". Configs are frozen in this task, so it changes in a later reviewed commit.

## QA status (Access Manager UI)

Below 760px the user table switches to one card per user (column name shown per field, statuses as color + text, actions stacked full-width); the desktop table is unchanged.

| Check | Result |
|---|---|
| Desktop visual check, 1920px | PASS |
| Mobile local visual check, 320px — no horizontal overflow, labels readable, all actions reachable | PASS (ARCHITECT, offline preview with fake users) |
| Independent mobile check (BROWSER / OBSERVER) | BLOCKED / PENDING — browser unavailable; a known QA limitation, not a confirmed UI defect |
| Automated tests (`npm test`) | 50/50 pass |

## Known limitations

- No real Cloudflare resource exists. The Durable Objects (P2.1), the gateway (P2.2) and the Admin Worker (P2.3) run only in the local Wrangler runtime; `worker/v2/store.doStub.mjs` is the older interface sketch they supersede.
- Production Cloudflare Access is not configured: as of P2.4-B2 the `cloudflare-access` admin mode fully verifies a Service Auth JWT (signature, `iss`/`aud`/`exp`/`nbf`/`iat`, algorithm, service identity) against a configured team's JWKS, but no real Access application, Service Auth policy or service token exists anywhere — see **Policy contract (not yet created)** under P2.4-B2 for exactly what still needs to be set up by hand, and on which Cloudflare dashboard, before this mode can be turned on for real.
- Rate limiting (gateway login, Admin Worker auth attempts, Admin Worker mutations) is implemented as of P2.4-B3 but is a no-op unless each Worker's `*_RATE_LIMIT_MODE` is explicitly `enforced` — see "P2.4-B3" below. No real Cloudflare Rate Limiting resource was created; `namespace_id` in both wrangler configs is a local placeholder label (production 1001–1003, staging 2001–2003, the latter not yet checked against the account).
- Independent mobile QA of the Access Manager (BROWSER / OBSERVER) is still pending — see the QA status table.
- Creation recovery (P2.4-B4) has no Manager UI controls yet: the page was out of scope, so pending users appear in the table with the non-active (red) user badge rather than a "pending" label, and reconcile / complete are Manager API calls (`/api/recovery*`, owner-token + Origin), not buttons. Replace key is the existing button.
- Extending a key's lifetime has no OWNER action yet: `replace-key` never extends (P2.4-C M-06), so an expired time-limited key can only be followed by a new user.
- A legacy (pre-registry-v2) pending user whose create was interrupted needs an explicit key-policy decision from the OWNER before it can be completed. A different `requestId` always creates a separate user — a client that retries with a fresh one (instead of the same one, as the Manager does) duplicates the user, not the key.
- Shared local state needs the single-runtime launcher (`npm run dev:access-cf`); two separate `wrangler dev` sessions do not share the Durable Objects. The launcher's state and secrets are temporary: users created there disappear when it stops. If it is killed instead of stopped with Ctrl+C, delete the admin token file by hand.
- The standalone `npm run dev:worker-cf` (gateway only) still cannot create users; end-to-end login is covered by the tests and by the launcher run.
- `wrangler dev` (not the tests, not a deployed Worker) also serves Miniflare's Local Explorer API at `/cdn-cgi/local/explorer/*` on the same loopback port, outside the gateway; it can inspect local Durable Object storage (digests only). Wrangler 4.152.0 has no flag to turn it off.
- Static Assets' default `html_handling` answers `/index.html` with a 307 to `/` — after the gate, so only for valid sessions.
- Windows: `wrangler dev --persist-to` under a very long path fails with `SQLITE_CANTOPEN` (path length limit); the default `.wrangler/state` (git-ignored) works.
- Node: the local servers still run on Node ≥ 18 (`engines`), but Wrangler 4.152.0 requires Node ≥ 22, so `npm test`, `npm run test:do`, `npm run test:gateway`, `npm run test:admin`, `npm run test:recovery`, `npm run dev:worker-cf` and `npm run dev:access-cf` need Node ≥ 22 (verified on Node 24.19.0).
- OS: Wrangler's README states it is "only supported on macOS 13.5+, Windows 11, and Linux distros that support glib 2.35" (following `workerd`'s OS policy). P2.1–P2.3 were developed and tested on Windows 10 Pro (build 19045), where all tests pass, but that platform is outside official support.
- `npm audit` (2026-10-24): 3 findings, all in the local dev toolchain — `undici` 7.0.0–7.30.0 bundled via `miniflare` (high; GHSA-4qv8-2p9j-2685, GHSA-f72v-6w45-q472, GHSA-xjj6-f33q-929c), reported transitively as moderate on `miniflare` and `wrangler`. None of it ships in Worker code. npm's only suggested fix is downgrading to `wrangler@4.35.0`, which was not applied.
- The file-backed store (`createFileBackend`) used by the local dev server and Manager is a single JSON file with no distributed consistency properties — fine for one local OWNER, not representative of a real DO deployment.
- The Manager's owner token is per-process-start and not rotatable without restarting it.
- Session absolute/idle TTLs use short, explicitly-labeled dev defaults; no production TTL policy has been approved.
