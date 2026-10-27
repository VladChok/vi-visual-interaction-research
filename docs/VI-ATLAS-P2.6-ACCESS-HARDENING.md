# VI Atlas · P2.6 Access Hardening · Technical Report

**Scope:** STAGING DEVELOPMENT · code and tests only · no deploy, no merge
**Base:** `09aeb59331b285c7c3401bdd69dd61f5cee796b6` (`docs(access): add P2.5-R1 key rotation result`)
**Branch:** `feature/private-access-p2-6-hardening` · Draft PR to `main`
**Date:** 2026-10-27
**Result:** 🔵 **READY FOR FRIDAY REVIEW**. All four tasks are implemented. `npm test` passes 230 of 230 (212 existing, 18 new). All 66 Atlas pages load under the new CSP with 0 violations.

No raw key, cookie, session or device token, owner token, Authorization header, account ID or e-mail appears here. No live staging key, session, user or device was read, created or changed. Every test ran locally: Wrangler's local runtime (Miniflare / workerd), in-memory stores, and throwaway values minted per run.

## Status legend

| Mark | Meaning |
|---|---|
| 🟢 PASS | verified live |
| 🔵 CHECK | verified by code and local tests, not live |
| 🟡 PENDING | waits for an OWNER decision or GO |
| ⚪ NOT STARTED | out of scope |

## 1. Summary

| # | Task | What changed | Status |
|---|---|---|---|
| 1 | Key TTL | A session can never outlive its key. Its absolute deadline is capped at the key's deadline at login. Every session check also requires the user's one live key to be `claimed` and unexpired; an expired key is marked `expired` and the session ends. Replace-key now takes an optional TTL, which can only shorten or set a deadline, never extend it (M-06). TTL is bounded at 1 s … 365 d. | 🔵 |
| 2 | Security headers | A strict Atlas CSP is sent on every gateway response; the login page gets its own nonce CSP. The gateway also sends `X-Frame-Options`, COOP, CORP, `Permissions-Policy` and HSTS (1 year, no `includeSubDomains`/`preload`). Static Assets stay behind the session gate, as before. | 🔵 |
| 3 | Access Manager UX | Busy lock: one change at a time, client-side and server-side (409 `busy`). A key-lifetime selector. Rows show a short id, `createdAt`, a "same label" badge, the key version and expiry. Each action asks for confirmation and names its exact target. A status region shows working / done / failed and replaces `alert()`. | 🔵 |
| 4 | Regression tests | 18 new tests in DO, Admin, Gateway, Manager and the local store. The existing 212 pass unchanged, and the new tests were mutation-checked. | 🔵 |

**Live key v3 (`gGeQ…`) is unaffected.** It has no expiry (`expires_at` null) and is `claimed`, so it passes the new live-key check. It needs no migration. Sessions opened with it keep the normal 12 h absolute / 30 min idle limits.

## 2. Task 1 — Key TTL

### 2.1 Enforcement (`worker/v2/do/AccessUser.mjs`, `worker/v2/store.mjs`)

- **At login:** `#startSession` stores `expires_at = min(now + 12 h, key.expires_at)`, or `now + 12 h` when the key has no expiry. `authenticate` returns the capped `expiresAt`.
- **On every request:** `validateSession` reads the user's live key (status `unused` or `claimed`).
  - More than one live key → `state_invariant`, which fails closed with 503.
  - The session is refused unless that key exists, is `claimed`, and is not past its deadline.
  - A key past its deadline is marked `expired` in the same transaction, and the session is expired with `active_session_id` cleared.
  - This also covers sessions written before P2.6, which have a 12 h deadline beyond the key's.
- **Existing sessions:** they cannot stretch a key's lifetime. Re-auth with an expired key returns 401 `invalid_key`, the same answer as any bad key.
- **Revocation:** revoke-key, replace-key, reset-device (key back to `unused`) and disable each end the session at once.
  - The first three already did so directly; the live-key check now also enforces it on every request (defence in depth).
- **Local store:** `startSession` caps the deadline the same way, `validateSession` applies the same live-key rule, and `mintKey` records `createdAt` (parity).

### 2.2 Issuing (`worker/admin/handler.mjs`, `manager/*`)

- `MAX_KEY_TTL_SECONDS = 31 536 000` (365 d) in both the Admin Worker and the Manager. Create, recovery-complete and replace-key accept only a positive whole number up to that value. Anything else returns 400 `invalid_ttl`, and nothing is minted.
- **replace-key with `keyTtlSeconds`:**
  - It is passed to `AccessUser.replaceKey`. The M-06 rules still apply in the same transaction:
    - an inherited deadline is kept exactly;
    - a TTL can only shorten it;
    - an unlimited key gets a deadline only if a TTL is given;
    - an expired key is refused with 409 `key_expired`.
  - Absent or `null` means "inherit".
- **Manager:**
  - The create and replace routes validate the TTL and pass it through.
  - `remoteStore` sends `keyTtlSeconds` only when it is set, and keeps one `requestId` across the create retry.

## 3. Task 2 — Security headers (`worker/v2/gateway.mjs`, `worker/loginPage.mjs`)

| Header | Value | Applies to |
|---|---|---|
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; style-src-elem 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` | every response except `/login`: assets, 302/401/403/404/405/413/429/503 |
| `Content-Security-Policy` (login) | `default-src 'none'; script-src 'nonce-…'; style-src 'nonce-…'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` | `/login` (GET, HEAD); a fresh 144-bit nonce on every response |
| `Strict-Transport-Security` | `max-age=31536000` | every response; browsers ignore it over plain http (RFC 6797 §8.1) |
| `X-Frame-Options` | `DENY` | every response |
| `Cross-Origin-Opener-Policy` | `same-origin` | every response |
| `Cross-Origin-Resource-Policy` | `same-origin` | every response |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` | every response |
| unchanged | `Cache-Control: private, no-store`, `Pragma`, `Vary: Cookie`, `nosniff`, `Referrer-Policy: no-referrer`, `X-Robots-Tag` | every response |

**Design notes**

- **Before P2.6:** the gateway CSP was only `frame-ancestors 'none'`.
- **Inline styles:** `'unsafe-inline'` in `style-src` exists only for the `style="--swatch:#…"` attributes in `index.html` and `modules/color.html`. `style-src-elem 'self'` still blocks any inline `<style>` element. Scripts never get inline or eval.
- **Login page:** only the gateway's own `/login` response, recognised by a CSP containing `'nonce-`, keeps its own policy. Any other response, including an asset carrying its own CSP, is overwritten with the Atlas CSP (tested).
- **HSTS for production:** one year without `includeSubDomains` or `preload`. Both would bind every subdomain of a future production domain, so they are left as that domain's decision (section 8).
- **Login page markup:** `loginPageHtml({ nonce })` validates the nonce format. Called without a nonce (v0.1 and local handlers), the markup is unchanged. 429 and 503 now show their own messages; every key failure still shows one generic message.

**Atlas compatibility check (local, 2026-10-27).**

- **Setup:**
  - A scratch server served `.site-dist` with the gateway's own `ATLAS_CSP` imported from the module. `frame-ancestors` was relaxed to `'self'` so a harness could frame each page, and `report-uri` was added.
  - All 66 HTML pages were loaded in the built-in browser.
- **Result:**

| Check | Result |
|---|---|
| Pages loaded | 66 / 66 |
| CSP violation reports | **0** |
| Positive control (inline `<script>` + `<style>` injected) | both blocked and reported (`script-src-elem`, `style-src-elem`) |
| `app.js` search on `search.html` | works (fetches `/search-index.json`, renders results) |
| `--swatch` style attributes on `index.html` | applied (`#f2cf66`) |

No Atlas content, design or 3D composition was changed. `.site-dist` is a build output and was not modified.

## 4. Task 3 — Access Manager UX (`manager/page.mjs`, `manager/handler.mjs`)

- **Double-click protection**, in three layers:
  1. Each Create, Replace and row action first opens a confirmation dialog that names the target. Being modal, it swallows a second click.
  2. All dashboard controls stay disabled until the request and the refresh finish.
  3. The server allows one state-changing `/api/*` call at a time per Manager process. A concurrent one gets 409 `busy`. Reads and `/api/login` are never blocked, and the lock is released in `finally`.
  - Across processes, the existing safeguards still apply: compare-and-swap on replace, and one `requestId` per create.
  - **Verified** in a local browser smoke test (throwaway in-memory store): a double submit of Create made exactly one user; a double click on Replace asked once and replaced once.
- **`createdAt` and same labels:**
  - Each row shows the label, a "same label" badge when another user has the same label (case-insensitive), a short id (`#` + the first 8 characters of `userId`), `created …`, the key status, the key version (DO mode), and `expires …` or `no expiry`.
  - Creating a user under a label that is already used asks first.
  - Every confirmation and status message names `"label" #shortId, created …`.
  - The key box says which user the shown key belongs to.
- **States:**
  - `#status` (`role="status"`, `aria-live="polite"`) shows *Working…*, *Done…* (including the new key's expiry) or a plain-language error for `busy`, `version_conflict`, `key_expired`, `no_active_key`, `no_active_session`, `user_not_found`, `invalid_ttl`, `already_created` and others.
  - `alert()` is gone.
- **Key lifetime selector:** 1 / 7 / **30 (default)** / 90 days, or no expiry. It applies to Create and Replace.
- **API:** `/api/state` now also returns `user.keyVersion`, `user.createdAt`, `keys[].version`, `keys[].createdAt` and `session.expiresAt`. It still returns no ids or digests of sessions or devices.
- **Unchanged:** the nonce CSP, the owner-token header, and the Host and Origin guards.

## 5. Task 4 — Tests

`npm test`: **230 / 230 pass** (validate + 14 `node --test` files). New tests:

| File | New tests | Covers |
|---|---|---|
| `tests/access-v2-do.test.mjs` | 4 | session capped at the key deadline despite activity; key marked expired; re-auth refused · pre-P2.6 session (12 h deadline) still dies at key expiry · null-expiry key keeps exactly 12 h · revoke and replace end the session; TTL on replace limits an unlimited key; the new key's session obeys it |
| `tests/access-v2-admin.test.mjs` | 3 | create and replace TTL bounds (0, −1, 1.5, "60", true, max+1 → 400; max → 201; nothing minted) · replace TTL limits, never extends · end to end: a live Atlas session closes when its 2 s key expires; re-login 401; key `expired`, no session |
| `tests/access-v2-gateway.test.mjs` | 3 | Atlas CSP and hardening headers on all 8 private asset kinds and 6 denial or error kinds · login nonce CSP: nonce-only, same nonce in header and HTML, fresh per response, HEAD too · an asset's own CSP is overwritten |
| `tests/manager.test.mjs` | 6 | 409 `busy` on concurrent create/replace; reads unblocked; lock released, also after a throw · TTL validation and pass-through, no extension · state rows tell same labels apart · page contains the selector, status region, target-naming confirm and no `alert(` · remote adapter sends the TTL (same `requestId` on retry) |
| `tests/access-v2.test.mjs` | 2 | local store parity: cap, expiry, 12 h for unlimited keys; no session without a live claimed key |

**Mutation check.** With the session cap and the live-key expiry check both removed from `AccessUser.mjs`, 3 of the 4 new DO tests fail. The fourth covers the null-expiry case and must pass either way. The file was restored and its diff checked.

**Fail-closed behaviour unchanged.** These existing tests still pass:

- missing DO binding or `ROUTING_SECRET` → 503 with no assets;
- corrupted state → generic error;
- rate limiter on, misconfigured → fail closed;
- every bad key → one identical 401.

**Staging build.** `npm run staging:dry-run`: preflight and `wrangler deploy --dry-run` PASS for the gateway and the Admin Worker. Nothing was uploaded.

## 6. Changed files

| File | Change |
|---|---|
| `worker/v2/do/AccessUser.mjs` | session capped at the key deadline; live-key check in `validateSession` |
| `worker/v2/store.mjs` | the same in the local store; `createUser` TTL override; key `createdAt` |
| `worker/v2/gateway.mjs` | `ATLAS_CSP`, `loginPageCsp`, HSTS, `Permissions-Policy`, XFO/COOP/CORP; login nonce |
| `worker/loginPage.mjs` | nonce support; 429/503 messages |
| `worker/admin/handler.mjs` | `MAX_KEY_TTL_SECONDS`; replace-key `keyTtlSeconds` |
| `manager/handler.mjs` | busy lock; TTL parsing and pass-through; new state fields |
| `manager/remoteStore.mjs` | TTL on create and replace |
| `manager/page.mjs` | TTL selector, status region, busy state, target-naming confirmations, same-label badge, short id, dates |
| `tests/access-v2-do.test.mjs`, `tests/access-v2-admin.test.mjs`, `tests/access-v2-gateway.test.mjs`, `tests/manager.test.mjs`, `tests/access-v2.test.mjs` | 18 new tests |
| `docs/VI-ATLAS-P2.6-ACCESS-HARDENING.md` | this report |

Not changed: Wrangler configs, `scripts/deploy-staging.mjs`, Cloudflare Access settings, secrets, Atlas sources and design, `.site-dist`.

## 7. Diagrams

### 7.1 Security Decision Flow

```mermaid
flowchart TD
  R[Request to the gateway] --> P{Path}
  P -->|/login GET/HEAD| LP[Login page + fresh nonce]
  LP --> LCSP[Login nonce CSP]
  P -->|/auth/login POST| O{Origin matches?}
  O -->|no| D403[403]
  O -->|yes| RL{Rate limit OK?}
  RL -->|no / limiter fault| D429[429 / 503 fail closed]
  RL -->|yes| K{Key valid?<br/>exists · not revoked · not expired}
  K -->|no| D401[401 invalid_key<br/>same answer for every failure]
  K -->|unused| CL[Claim: bind this device]
  K -->|claimed| DV{Device cookie matches?}
  DV -->|no| D401
  DV -->|yes| S
  CL --> S[New session<br/>expires = min now+12h, key deadline<br/>previous session replaced]
  S --> OK302[302 to Atlas + __Host- cookies]
  P -->|anything else| C{Session cookie?}
  C -->|no| DL[302 /login or 401]
  C -->|yes| V{validateSession}
  V --> V1{User active?<br/>session active and current?}
  V1 -->|no| DL
  V1 -->|yes| V2{Absolute and idle<br/>limits OK?}
  V2 -->|no| DL
  V2 -->|yes| V3{One live key,<br/>claimed, not expired?}
  V3 -->|expired| EX[Mark key expired<br/>expire session] --> DL
  V3 -->|no| DL
  V3 -->|yes| A[ASSETS.fetch]
  A --> H[Security headers:<br/>Atlas CSP · HSTS · XFO · COOP · CORP<br/>Permissions-Policy · no-store]
  DL --> H
  D401 --> H
  D403 --> H
  D429 --> H
  OK302 --> H
  LCSP --> H2[Same headers,<br/>login CSP kept]
  X[DO / binding / secret fault] --> D503[503 unavailable, no assets] --> H
```

### 7.2 Deployment Pipeline

```mermaid
flowchart LR
  B[feature/private-access-p2-6-hardening] --> T[npm test<br/>230/230]
  T --> CSP[CSP check<br/>66 pages, 0 violations]
  CSP --> DR[staging:dry-run<br/>gateway + admin PASS]
  DR --> PR[Draft PR → main]
  PR --> FR{FRIDAY REVIEW}
  FR -->|changes| B
  FR -->|accept| GO{OWNER GO<br/>staging deploy}
  GO --> DEP[deploy-staging.mjs gateway/admin<br/>--deploy --confirm=staging-worker-name]
  DEP --> SV[Staging validation<br/>section 8]
  SV -->|fail| RB[wrangler rollback<br/>to 6e0b2a62 / a51b5c13]
  SV -->|pass| FA{FRIDAY accept}
  FA --> M[Merge to main<br/>separate approval]
  M -.-> PROD[Production<br/>future, separate brief]
```

## 8. Staging validation proposal (🟡 needs OWNER GO; nothing below has been run)

**Preconditions**

- FRIDAY has accepted this PR.
- The OWNER gives "GO P2.6 staging".
- The current versions are recorded for rollback: gateway `6e0b2a62`, Admin `a51b5c13`.

| Step | Who | Action | Pass criterion |
|---|---|---|---|
| S1 | Claude | `node scripts/deploy-staging.mjs gateway --deploy --confirm=vi-atlas-access-v2-staging`, then the same for `admin` with its staging name. Both go through preflight and dry-run first. | both deploy; the new version ids are recorded; deployment output is filtered (no e-mail) |
| S2 | Claude | `curl -sI` on `/login` and `/style.css` without a cookie. Headers only; no body, no cookie. | `/login`: nonce CSP, a different nonce on two requests. `/style.css`: 302, Atlas CSP. Both: HSTS, XFO, COOP, CORP, Permissions-Policy, `no-store` |
| S3 | OWNER | Open the Atlas with the existing v3 session or a v3 re-login on the bound device. Browse index, a module, a case, search and colour. DevTools console open. | Atlas works; **no CSP errors in the console**; v3 still `claimed`; no new key or device |
| S4 | Claude | Read-only `GET /admin/users` (sanitized script) | user `oiD3…` unchanged: `keyVersion` 3, v3 claimed, `expiresAt` null; user `2w8h…` unchanged |
| S5 | OWNER | Open the Manager (restart with the new code at the OWNER's instruction). Check the rows: short id, created date, v3, "no expiry". No click on Create or Replace. | the new UX renders; no actions taken |
| S6 *(optional, separate GO)* | OWNER | TTL live test with a **throwaway** staging user (`p26-ttl-test`, 1-day key). The OWNER creates it in the Manager and logs in from a separate browser profile. Claude then shortens the deadline using an Admin replace-key with `keyTtlSeconds: 120`; the OWNER logs in with the new key. | after ~2 min: Atlas closes for that profile; re-login gives 401; key `expired`. **Cleanup:** Disable and Revoke key for `p26-ttl-test`. `oiD3…` is untouched throughout. |

- **Rollback:** `wrangler rollback` of both staging Workers to the recorded versions, with `--config <file> --env staging`. No data migration is involved, so rollback is safe in both directions.
- **Stop rule:** any 5xx, CSP error on an Atlas page, or change to `oiD3…` → STOP, then roll back on OWNER instruction.

## 9. Risks and open points

| # | Point | Assessment |
|---|---|---|
| R1 | `style-src 'unsafe-inline'` remains, only for `style=` attributes | Low. Inline `<style>` is blocked by `style-src-elem`, and scripts never run inline. It can be removed if the swatches move to classes, which is an Atlas design change and out of scope. |
| R2 | HSTS sent on the staging `workers.dev` host | No new effect: `workers.dev` already enforces HTTPS. A production domain decides `includeSubDomains`/`preload` separately. |
| R3 | The busy lock is per Manager process | Two Manager processes are not serialised by it. Replace stays protected by compare-and-swap and create by `requestId`, as in P2.4. |
| R4 | Local store: `keyTtlSeconds: null` on create means "store default" | The default is `null` (no expiry), so the behaviour matches DO mode unless a local store is started with a default TTL. Local dev only. |
| R5 | Sessions opened before deploy | They keep their stored deadline, but the live-key check applies from the first request after deploy, so no session can outlive an expired key. v3 has no expiry, so the OWNER's session is unaffected. |
