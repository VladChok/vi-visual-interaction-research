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
- **Admin auth** (`worker/admin/auth.mjs`, `ADMIN_AUTH_MODE`): `dev-token` (local) = Bearer token ≥ 32 chars compared in constant time, accepted only for loopback hosts and requests without an `Origin`. `cloudflare-access` is the production boundary (Service Auth token + `Cf-Access-Jwt-Assertion` verification + HMAC request signing) and currently denies everything. No mode → 503.
- **Manager state** (both modes): `GET /api/state` and the create/status responses are allow-listed too. Before P2.3 the local mode returned `device.deviceId` and `session.sessionId`, which in the local store are the device and session cookie values; they are no longer exposed. New column: **Last login**.
- **Shared local state**: two separate `wrangler dev` processes do NOT share the Durable Objects — JS RPC from the Admin Worker to an `AccessUser` in another dev session never reached the object. Cloudflare documents DO bindings via `script_name` within one dev command, where only the primary Worker gets a port. So `npm run dev:access-cf -- --admin-token-file <path outside the repo>` (`scripts/serve-access-cf-local.mjs`) runs both Workers in one Wrangler local runtime and exposes the gateway on `127.0.0.1:8787` and the Admin Worker on `127.0.0.1:8788` (no `/cdn-cgi/` Local Explorer). Then start a second Manager, e.g. `MANAGER_PORT=4177 MANAGER_BACKEND=do MANAGER_ADMIN_URL=http://127.0.0.1:8788 MANAGER_ADMIN_TOKEN_FILE=<same file> npm run manager`.
- **Tests**: `npm run test:admin` (`tests/access-v2-admin.test.mjs`, also in `npm test`). A live run on the launcher (Manager → Admin Worker → DO → Atlas login → assets → revoke via Manager → immediate denial) passed on 2026-10-24.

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
- Production Cloudflare Access is not configured: no Access application, service token or JWT verification exists; the `cloudflare-access` admin mode denies every request until it is built and reviewed.
- No production rate limiting yet — neither on the gateway login (the local gate's in-memory limiter is not used there; brute force is bounded by the 256-bit key secret) nor on the Admin API. Planned with P2.4.
- Independent mobile QA of the Access Manager (BROWSER / OBSERVER) is still pending — see the QA status table.
- Shared local state needs the single-runtime launcher (`npm run dev:access-cf`); two separate `wrangler dev` sessions do not share the Durable Objects. The launcher's state and secrets are temporary: users created there disappear when it stops. If it is killed instead of stopped with Ctrl+C, delete the admin token file by hand.
- The standalone `npm run dev:worker-cf` (gateway only) still cannot create users; end-to-end login is covered by the tests and by the launcher run.
- `wrangler dev` (not the tests, not a deployed Worker) also serves Miniflare's Local Explorer API at `/cdn-cgi/local/explorer/*` on the same loopback port, outside the gateway; it can inspect local Durable Object storage (digests only). Wrangler 4.152.0 has no flag to turn it off.
- Static Assets' default `html_handling` answers `/index.html` with a 307 to `/` — after the gate, so only for valid sessions.
- Windows: `wrangler dev --persist-to` under a very long path fails with `SQLITE_CANTOPEN` (path length limit); the default `.wrangler/state` (git-ignored) works.
- Node: the local servers still run on Node ≥ 18 (`engines`), but Wrangler 4.152.0 requires Node ≥ 22, so `npm test`, `npm run test:do`, `npm run test:gateway`, `npm run test:admin`, `npm run dev:worker-cf` and `npm run dev:access-cf` need Node ≥ 22 (verified on Node 24.19.0).
- OS: Wrangler's README states it is "only supported on macOS 13.5+, Windows 11, and Linux distros that support glib 2.35" (following `workerd`'s OS policy). P2.1–P2.3 were developed and tested on Windows 10 Pro (build 19045), where all tests pass, but that platform is outside official support.
- `npm audit` (2026-10-24): 3 findings, all in the local dev toolchain — `undici` 7.0.0–7.30.0 bundled via `miniflare` (high; GHSA-4qv8-2p9j-2685, GHSA-f72v-6w45-q472, GHSA-xjj6-f33q-929c), reported transitively as moderate on `miniflare` and `wrangler`. None of it ships in Worker code. npm's only suggested fix is downgrading to `wrangler@4.35.0`, which was not applied.
- The file-backed store (`createFileBackend`) used by the local dev server and Manager is a single JSON file with no distributed consistency properties — fine for one local OWNER, not representative of a real DO deployment.
- The Manager's owner token is per-process-start and not rotatable without restarting it.
- Session absolute/idle TTLs use short, explicitly-labeled dev defaults; no production TTL policy has been approved.
