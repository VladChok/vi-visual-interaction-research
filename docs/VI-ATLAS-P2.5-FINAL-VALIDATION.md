# VI Atlas · P2.5 Final Access Validation

**Scope:** STAGING ONLY · read-only verification · production on HOLD
**Run:** 2026-10-27, 01:05–01:09 UTC
**Source:** `adbb8e02684430c2d8869cf90596dd803d89ef87` (branch `feature/private-access-p2-5-manager-csp`, clean, equal to origin)
**Recommendation:** 🟡 **HOLD**. Every live check passed; one blocker remains: the v2 key is treated as exposed and has to be rotated with a separate OWNER GO (section 5).

No raw key, cookie, session or device token, owner token, Authorization header, account ID or e-mail appears in this document. User and key IDs are shortened; they are identifiers, not credentials (`worker/v2/do/keyFormat.mjs`).

## Status legend

| Mark | Meaning |
|---|---|
| 🟢 PASS | verified live, matches the expectation |
| 🟡 PENDING | waits for an OWNER decision |
| 🟠 CHANGE | proposed change; not made |
| 🔵 CHECK | verified by code and tests, not live |
| 🔴 FAIL / STOP | invariant broken |
| ⚪ NOT STARTED | out of scope for P2.5 |

## 1. Deployed state

| Item | State | Time (UTC) | Evidence |
|---|---|---|---|
| Cloudflare account | the single expected staging account | 01:05 | `wrangler whoami` (compared, not printed) |
| Gateway `vi-atlas-access-v2-staging` | version `6e0b2a62` at 100% | 01:05 | `wrangler deployments list --config wrangler.v2.jsonc --env staging` |
| Admin `vi-atlas-access-admin-staging` | version `a51b5c13` at 100%, behind Cloudflare Access (service token) | 01:05 | `wrangler deployments list --config wrangler.admin.jsonc --env staging` |
| Storage | Durable Objects (`AccessUser`), staging namespace | — | `wrangler.v2.jsonc` `env.staging` |
| Access Manager v0.2 | `127.0.0.1:4176` only, nonce CSP, backend = Admin via Cloudflare Access | 01:05 | process + listener check; commit `adbb8e0` |
| Local tests | 212 / 212 pass | 01:07 | `npm test` |

## 2. Task A · Server state (Admin → Durable Objects)

Read at 01:05:13 and again at 01:08:36 through `GET /admin/users` (the Manager's own Access backend code, sanitized output). Not taken from an open Manager tab.

| # | Check | Result | Value | Status |
|---|---|---|---|---|
| A1 | Active test user exists | `oiD3…` is `active` | label `staging-smoke-01` | 🟢 PASS |
| A2 | `keyVersion = 2` | 2 | — | 🟢 PASS |
| A3 | Key v1 remains revoked | `14G-…` `revoked` | revoked by replace-key at 00:15:59.942 | 🟢 PASS |
| A4 | Key v2 `unused → claimed` | `wpHz…` `claimed` | created 00:15:59.942 | 🟢 PASS |
| A5 | `claimedAt` set | 00:43:55.546 | `expiresAt = null` (see C-3) | 🟢 PASS |
| A6 | Device binding renewed | `boundAt` 00:43:55.546 (was 2026-10-26 21:17:11.503) | session bound to this device | 🟢 PASS |
| A7 | Exactly one valid session | 1 active, created 00:43:55.546, absolute expiry 12:43:55.546 | `lastSeenAt` 01:05:44 (touched by B checks) | 🟢 PASS |
| A8 | `lastLoginAt` = new login | 00:43:55.546 = claim time = session creation | — | 🟢 PASS |
| A9 | Earlier duplicate user stays disabled | `2w8h…` `disabled`, key revoked, no device, no session, `updatedAt` unchanged since 2026-10-26 20:19:30 | — | 🟢 PASS |
| A10 | No other users | 2 records, 1 active | — | 🟢 PASS |

## 3. Task B · Access security

### 3.1 Authorized browser (the OWNER's Chrome profile, 01:05:47)

A temporary tab in the OWNER's regular Chrome profile was opened and closed afterwards. Same-origin `fetch`; only status and headers were recorded, no cookies read.

| Resource | Status | Type | Size | Status |
|---|---|---|---|---|
| `/` (knowledge map) | 200 | text/html | 9.9 KB | 🟢 PASS |
| `/modules/shapes` (VI Shapes) | 200 | text/html | 65.8 KB | 🟢 PASS |
| `/research` | 200 | text/html | 11.6 KB | 🟢 PASS |
| `/read/docs/09-shape-grammar` | 200 | text/html | 12.5 KB | 🟢 PASS |
| `/raw/docs/09-shape-grammar.md` (private Markdown) | 200 | text/markdown | 7.2 KB | 🟢 PASS |
| `/raw/cases/doom.md` | 200 | text/markdown | 2.2 KB | 🟢 PASS |
| `/raw/README.md` | 200 | text/markdown | 4.2 KB | 🟢 PASS |
| `/app.js`, `/style.css` | 200 | js / css | — | 🟢 PASS |
| `/search-index.json`, `/assets/manifest.json`, `/assets/layouts/doom.svg` | 200 | json / svg | — | 🟢 PASS |
| `/does-not-exist` | 404, empty body | — | — | 🟢 PASS |

No requests to third-party origins. Every response carries `Cache-Control: private, no-store`, `Pragma: no-cache`, `Vary: Cookie`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: frame-ancestors 'none'`.

### 3.2 Anonymous client (curl, no cookies, no tokens, 01:05:58)

The same 13 paths were requested 11 seconds after the authorized fetches.

| Check | Result | Status |
|---|---|---|
| HTML request (`Accept: text/html`) | 302 → `/login`, empty body, for all 13 paths | 🟢 PASS |
| Any other request | 401 `{"error":"unauthorized"}` (24 B), for all 13 paths | 🟢 PASS |
| Public cache | anonymous responses carry no `cf-cache-status` and no content. Authorized responses show `HIT` from the Workers Static Assets store, which is read only after the session check (`run_worker_first`); an anonymous request straight after an authorized `HIT` is still denied | 🟢 PASS |
| `/login` | public, 200, inline page, no assets | 🟢 PASS |
| Methods | `GET /auth/login` 405 · `POST /app.js` 405 · `PUT /` 405 · `HEAD /app.js` 401 | 🟢 PASS |
| Path tricks | `/login/`, `/LOGIN`, `/login.html`, `//app.js`, `/%61pp.js`, `/login/../app.js`, `/login/%2e%2e/app.js`, `/app.js?x=1`, `/login;x` → 401; `/login%00` → 400 at the edge | 🟢 PASS |
| Forged session cookie | 401 (302 for HTML); the gateway clears the cookie (`Max-Age=0`) | 🟢 PASS |
| Forged device cookie only | 401 | 🟢 PASS |
| Login without or with a foreign `Origin` | 403 `forbidden` | 🟢 PASS |
| Login with an invented key, malformed JSON, empty body | 401 `invalid_key`; the invented key fails the routing tag and never reaches a Durable Object | 🟢 PASS |
| Error responses leak nothing | bodies are fixed short codes; headers carry no internals; one generic `invalid_key` for every login failure | 🟢 PASS |

### 3.3 Earlier live tests in this stage (2026-10-26/27)

| Test | Result | Status |
|---|---|---|
| First login, v1 claim | session + device created, Atlas opened | 🟢 PASS |
| Device binding: claimed key from a cookieless Incognito window | `POST /auth/login` → 401, no new session (server-side sanitized tail) | 🟢 PASS |
| Session revocation | `revoke-session` → `ok`; the original Chrome went to `/login`; key and device kept | 🟢 PASS |
| Key replacement v1 → v2 | v1 revoked, v2 unused, `keyVersion` 2, no session | 🟢 PASS |
| Replacement-key login (v2) | claim, device rebind, one session (section 2) | 🟢 PASS |
| Revoked key cannot log in | covered by `tests/access-v2-do.test.mjs` ("a revoked key cannot log in again") and `tests/worker.test.mjs` test 4. Not tried live: it needs the raw v1 key, and no login on the OWNER's behalf is allowed | 🔵 CHECK |

## 4. Task C · Security review

| # | Finding | Severity | Status |
|---|---|---|---|
| C-1 | The v2 key is treated as exposed (it appeared in conversation text). As long as v2 stays `claimed`, a raw-key holder without the bound device cookie gets `device_mismatch` → 401. **`reset-device` would turn v2 back to `unused` and make it claimable by anyone who holds it.** | High, staging | 🟡 PENDING rotation |
| C-2 | Keyholder race on `unused` keys: the first valid claim deletes any previous device binding (`AccessUser.authenticate()`). An unused key is a bearer credential until it is claimed. | Medium, by design | 🟢 documented |
| C-3 | Keys have no TTL (`expiresAt = null`); replace-key inherits it, and the Admin API passes no TTL. | Medium, staging | 🟠 CHANGE proposed |
| C-4 | Atlas pages ship only `frame-ancestors 'none'` as CSP; no `script-src` restriction. HSTS is covered by the `.dev` preload list on workers.dev, but a custom production domain needs an explicit header. | Low | 🟠 CHANGE proposed |
| C-5 | Manager: no double-click guard on Create (S2-2); `/api/state` drops `createdAt` (S2-4); duplicate labels look identical in the UI. | Low (operator UX) | 🟠 CHANGE proposed |
| C-6 | The login page shows one error text for 401, 429 and 503. This is correct for oracles, but operators need the network status to tell them apart. | Info | 🟢 accepted |

## 5. Safe rotation plan for v2 (needs a separate OWNER GO; not executed)

Derived from `AccessUser.replaceKey()`, `resetDevice()` and `authenticate()` at `adbb8e0`.

1. **Precheck (read-only):** exact userId `oiD3…`, `keyVersion = 2`, v2 `claimed`, staging account, gateway and Admin versions unchanged.
2. **Do not use `reset-device`** while v2 is exposed (C-1).
3. **One `replace-key` with `expectedKeyVersion: 2`**, clicked by the OWNER in the Manager row identified by its status. This one transaction revokes v2, revokes the active session and creates v3 `unused` with `keyVersion = 3`. A concurrent or stale replace fails with `version_conflict`.
4. **v3 handling:** the OWNER stores v3 privately and never pastes it into chat, tickets or GitHub. Claude never reads it.
5. **Claim v3 at once** in the OWNER's regular Chrome, so the window in which v3 is claimable by anyone (C-2) stays short.
6. **Verify (read-only):** v2 `revoked`; v3 `claimed`; `claimedAt` = `boundAt` = `lastLoginAt` = the OWNER's login time; exactly one session. If `claimedAt` does not match the OWNER's own login, revoke v3 at once and stop.
7. **When P2.5 ends:** revoke the remaining test key, or disable the test user, because of C-3.

## 6. Diagrams

### 6.1 Authentication decision flow

```mermaid
flowchart TD
  R["Request to Gateway"] --> P{"Path"}
  P -->|"GET or HEAD /login"| LP["200 inline login page"]
  P -->|"POST /auth/login"| O{"Origin equals gateway origin?"}
  P -->|"other method"| M405["405 method_not_allowed"]
  P -->|"GET or HEAD, any other path"| S{"Session cookie valid in AccessUser?<br/>active user, active session,<br/>not idle 30 min, not past 12 h"}
  S -->|"yes"| A["env.ASSETS.fetch<br/>200 private, no-store"]
  S -->|"no, HTML"| L302["302 to /login<br/>stale cookie cleared"]
  S -->|"no, other"| U401["401 unauthorized"]
  O -->|"no"| F403["403 forbidden"]
  O -->|"yes"| RL{"Rate limit OK?"}
  RL -->|"limited"| T429["429 rate_limited"]
  RL -->|"limiter missing"| E503["503 unavailable"]
  RL -->|"ok"| K{"Key format and routing tag valid?"}
  K -->|"no"| IK["401 invalid_key"]
  K -->|"yes"| D["AccessUser.authenticate"]
  D --> UA{"User active and one live key,<br/>digest matches, not expired?"}
  UA -->|"no"| IK
  UA -->|"key unused"| CL["CLAIM: replace device binding,<br/>key claimed, new session"]
  UA -->|"key claimed"| DV{"Device cookie matches bound device?"}
  DV -->|"no"| IK
  DV -->|"yes"| NS["New session on bound device"]
  CL --> OK["302 to /<br/>session and device cookies<br/>HttpOnly, Secure, SameSite Strict"]
  NS --> OK
```

### 6.2 Deployment and security pipeline

```mermaid
flowchart LR
  subgraph DEV["Local"]
    G["Git branch<br/>adbb8e0"] --> T["npm test<br/>212 pass"]
    T --> B["Build .site-dist"]
    B --> DS["scripts/deploy-staging.mjs<br/>guards: staging env only,<br/>assets behind Worker,<br/>no dev tokens"]
    MGR["Access Manager v0.2<br/>127.0.0.1:4176<br/>nonce CSP, owner token"]
  end
  subgraph CF["Cloudflare staging"]
    GW["Gateway Worker<br/>vi-atlas-access-v2-staging<br/>6e0b2a62, run_worker_first"]
    AS["Static Assets<br/>Atlas, Shapes, Markdown"]
    DO["Durable Objects<br/>AccessUser per user"]
    CA["Cloudflare Access<br/>service-token policy"]
    AD["Admin Worker<br/>vi-atlas-access-admin-staging<br/>a51b5c13"]
  end
  PROD["Production<br/>HOLD"]
  DS -->|"wrangler --env staging"| GW
  DS -->|"wrangler --env staging"| AD
  GW -->|"only after valid session"| AS
  GW --> DO
  MGR -->|"client id and secret files"| CA --> AD --> DO
  USER["Browser"] -->|"HTTPS"| GW
  DS -.->|"blocked until ACCEPT"| PROD
```

## 7. Results summary

| Area | Result |
|---|---|
| Task A · server invariants (A1–A10) | 🟢 PASS |
| Task B · authorized access | 🟢 PASS |
| Task B · anonymous and negative tests | 🟢 PASS |
| Task B · revoked key | 🔵 CHECK (tests; live needs the OWNER) |
| Task C · exposed v2 rotation | 🟡 PENDING OWNER GO |
| Task C · TTL, CSP, Manager UX | 🟠 CHANGE proposed, not made |
| Production | ⚪ NOT STARTED (HOLD) |

**Recommendation: 🟡 HOLD P2.5.** Exit criterion: the rotation in section 5 is executed with an OWNER GO and verified read-only. After that, P2.5 can be accepted; C-3 to C-5 can then be carried into the production-readiness stage.
