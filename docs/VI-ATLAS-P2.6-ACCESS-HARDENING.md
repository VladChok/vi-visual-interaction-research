# VI Atlas · P2.6 Access Hardening · Technical Report

**Scope:** STAGING DEVELOPMENT · code and tests only · no deploy, no merge
**Base:** `09aeb59331b285c7c3401bdd69dd61f5cee796b6` (`docs(access): add P2.5-R1 key rotation result`)
**Branch:** `feature/private-access-p2-6-hardening` · **Draft PR #1**, base **`feature/private-access-p2-5-manager-csp`** (stacked: its tip is the base `09aeb59`, so the PR diff is exactly P2.6; `main` does not yet contain the P2.x chain)
**Date:** 2026-10-27
**Revision:** P2.6-R2 (on R1 `258fdf1`). R2 covers the final safety edge cases: response integrity and refresh failure in the Manager (section 4.2) and a fail-closed pre-rollback check (section 8.3). R1 covered Manager mutation safety (section 4.1), the corrected staging runbook and the rollback conditions (section 8), and the base branch (header and section 7.2).
**Result:** 🔵 **READY FOR FRIDAY RE-REVIEW**. `npm test` passes 257 of 257 (212 from before P2.6, 18 added in P2.6, 16 added in R1, 11 net added in R2). All 66 Atlas pages load under the new CSP with 0 violations.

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
| 3 | Access Manager UX | Busy lock: one change at a time, client-side and server-side (409 `busy`). **R1:** the lock is held until the refresh ends; Replace carries the version the OWNER saw; an unknown outcome is never retried and requires a read-only check plus an explicit unlock. A key-lifetime selector. Rows show a short id, `createdAt`, a "same label" badge, the key version and expiry. Each action asks for confirmation and names its exact target. A status region shows working / done / failed and replaces `alert()`. | 🔵 |
| 4 | Regression tests | 18 P2.6 tests and 16 R1 tests in DO, Admin, Gateway, Manager, the local store and the rollback check. The existing 212 pass unchanged, and the new tests were mutation-checked. | 🔵 |
| R1 | Runbook and rollback | S2 now lists the correct anonymous responses (401 / 302 / 200), pinned by a test. Section 8.3 states the rollback conditions, backed by a read-only pre-rollback check (`scripts/rollback-check.mjs`). | 🔵 |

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

### 4.1 Mutation safety (P2.6-R1)

The first P2.6 version released its lock *before* the follow-up `refresh()`, which FRIDAY flagged. Every mutation now goes through one runner, `manager/mutationRunner.mjs`. The page embeds this function **by its source**, and the tests import the same code, so the tested code is the code that runs.

- **Lock:**
  - The lock is taken before the request and released only after the follow-up `GET /api/state` has finished, even when that refresh fails.
  - While it is held, every Create, Replace and row action returns at once and sends nothing. Rows rebuilt during the refresh come back locked.
- **Two layers behind the lock:**
  1. Each action opens a confirmation dialog that names its target. The dialog is modal, so it swallows a double click.
  2. The server allows one state-changing call at a time per Manager process; a second one gets 409 `busy`.
- **Stale or repeated Replace:**
  - The page sends the key version the OWNER *saw* (`expectedKeyVersion`). The Manager passes it to the compare-and-swap, and the DO adapter uses it without re-reading state.
  - A second attempt based on the same view is refused with 409 `version_conflict`. It mints no key, and the page locks for a check (see below).
  - An invalid version gets 400 `invalid_version`.
- **Confirmed refusal vs. unknown outcome:**
  - `api()` marks a 4xx as **refused**: the Manager answered and nothing happened. This covers `busy`, `version_conflict`, `invalid_ttl` and `key_expired`. (R2 narrows this to a 4xx with a well-formed JSON error code; see 4.2.)
  - A network error after sending, or a 5xx, is **unknown**: the Admin Worker may already have acted.
  - A refused operation only shows its message, and the controls unlock after the refresh.
  - **Exception, found in the browser smoke test:** after the connection dropped *after* the server had acted, Chrome **resent the POST on its own**. The first request rotated the key (v1 → v2). The resent copy carried the version the OWNER saw (v1), so the compare-and-swap refused it with 409 `version_conflict`, and there was no second rotation.
    - Read as a plain refusal, that 409 would have told the OWNER "nothing happened" while their raw key was lost.
    - So `version_conflict` on Replace, and `already_created` / `creation_incomplete` on Create, count as **unknown**: they can be the browser's own resend of a request that succeeded.
- **Unknown outcome:**
  - Nothing is retried automatically. All mutations stay **locked**, and a red panel shows what was attempted.
  - The OWNER must first run **Check state (read-only)**, which is a plain `GET /api/state` and sends no mutation.
  - For **Replace**, the check compares the key version before and after:
    - *"A replacement DID happen: now v(N+1); its raw key never reached this page and cannot be shown again; the previous key no longer works; replacing again would be a new rotation — only deliberately"*, or
    - *"No replacement happened: still vN"*.
  - For **Create**, the check lists any user with that label that was not there before.
  - Only then is **I have checked — unlock** enabled. Unlocking is the OWNER's explicit decision, and a failed check keeps the lock.
- **Server lock:** unchanged. Reads and `/api/login` are never blocked, and the lock is released in `finally`.
- **Across processes:** compare-and-swap on replace and one `requestId` per create still apply.
- **Verified:**
  - by tests: section 5, P2.6-R1 1–8;
  - again in a local browser smoke test (throwaway in-memory store; writes slowed by 600 ms, `/api/state` delayed by 1.2–1.5 s, one answer dropped after the store had acted):
    - a double submit of Create made exactly one user, and a third submit during the slow refresh did nothing;
    - every control stayed disabled until the slow refresh ended;
    - Replace with a dropped answer showed *Result unknown* plus the reconcile panel, with everything locked; clicks on Replace, Create and Unlock did nothing;
    - the read-only check reported *"A replacement DID happen … now on key v2 (was v1)"*, and Unlock then became available;
    - the server held exactly one rotation (v2).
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

### 4.2 Response integrity and refresh failure (P2.6-R2)

R1 treated any HTTP 2xx as success and read the body with `res.json().catch(() => ({}))`, so a truncated or corrupt success body became `{}`, an "OK" with nothing in it. R2 closes this and the stale-list case. Every rule lives in `manager/mutationRunner.mjs`, which the page embeds by its source.

- **One response parser, `parseApiResponse(status, text)`:**
  - **Success** only for a 2xx whose body is a JSON **object**. A corrupt, truncated, empty, `null`, array or scalar body is **unknown** (`bad_response`): the server may have acted.
  - **Refused** only for a 4xx carrying a well-formed JSON error code (`[a-z0-9_]{1,64}`). A 4xx with a corrupt body, a 3xx, any 5xx and a network error are **unknown**.
  - Error codes from the server are never echoed unless they match that pattern, so a body can never carry a key or a token into a status message.
- **Required fields:** each action declares what its success must carry (`validate`). A success without it is **unknown** (`incomplete_response`) and is never shown as done.
  - **Create:** `rawKey`, plus `user.userId` and `user.label`.
  - **Replace:** `ok: true` and `rawKey`.
  - **Other row actions:** `ok: true`.
  - A key must be a trimmed string of 16–512 characters; `showRawKey` refuses anything else.
- **Display failure:** if showing the one-time key throws, the key box is cleared at once (`discard`) and the outcome is **unknown** (`display_failed`). The panel says *"Result not displayed — locked."* and that the key cannot be shown again. The runner keeps no copy: the key exists only inside `done()` and the key box.
- **Unknown outcome:** as in R1, everything stays locked, nothing is repeated, and only a read-only check followed by **I have checked — unlock** releases it.
- **Refresh failure after a mutation:** if the mutation finished (done, or refused) but the follow-up `GET /api/state` failed or returned a list that is not an array (`bad_state`), the list on screen predates the change. So the runner **does not unlock**:
  - The outcome gets `stale: true`, the panel says *"List out of date — locked."*, and every Create, Replace and row action stays disabled.
  - **Check state (read-only)** re-reads the list. If it fails again, the lock stays and the check can simply be run again. If it succeeds, it describes the re-read row, and only then is the explicit unlock enabled.
  - No mutation is sent at any point while stale (tested: three further attempts sent nothing).
- **No logging:** the page script contains no `console.*`, `localStorage`, `sessionStorage` or `indexedDB`, and no status is built from a key (tested).
- **Verified in a local browser smoke test** (throwaway in-memory store; the scratch server corrupts or strips the next answer *after* the store has acted, or answers 503 on the next `GET /api/state` requests). The key was never read: only whether the key box was shown and the key's length were checked.
  - **HTTP 200 with truncated JSON on Replace:** *Result unknown — locked* (`bad_response`), no key box, every action disabled, unlock disabled. The server held exactly one rotation (v1 → v2). The check enabled the unlock; after it, the actions came back.
  - **Create answered without `rawKey`:** *Result unknown* (`incomplete_response`), no key box. A second Create click while locked sent nothing, and one user was created. The check reported *"A user WAS created … Its key never reached this page; use Replace key deliberately …"*.
  - **Replace succeeded, then two `GET /api/state` failed:** the key box was shown, then cleared; *List out of date — locked*. The first check failed (*"The state could not be read … actions stay locked"*), the second re-read the row, and only then was the unlock enabled. One rotation in total.
  - The network log shows exactly three POSTs for the three scenarios, with no resend.

## 5. Task 4 — Tests

`npm test`: **257 / 257 pass** (validate + 15 `node --test` files).

**P2.6-R2 tests (11 net):**

| File | Tests | Covers |
|---|---|---|
| `tests/manager.test.mjs` | 7 new | **1** `parseApiResponse`: only a 2xx JSON object is success; 2xx with corrupt, empty, `null`, array, scalar or HTML body → unknown; only a 4xx JSON error code is a refusal; a corrupt 4xx, 3xx and 5xx → unknown; an odd error value is never echoed · **2** HTTP 200 with corrupt JSON on Replace (the server did rotate): unknown, nothing shown, locked, no retry, the check shows v1 → v2, one rotation · **3** HTTP 200 and 201 without `rawKey`, on Create and on Replace: unknown `incomplete_response`, `done()` never ran, no unlock before the check · **4** exception while displaying the key: unknown `display_failed`, the key box cleared, locked; the key is in no status, state or outcome; no second rotation · **5** mutation succeeded but the refresh failed: locked, `stale`; three further attempts send nothing; a failed re-check keeps the lock; a good one allows the explicit unlock; one rotation · **6** a refused mutation whose refresh failed is locked too · **7** the page requires `rawKey` on Create and Replace, clears the key box on a display failure, treats a bad `/api/state` as a refresh failure, and logs or stores nothing |
| `tests/rollback-check.test.mjs` | 9 (was 5) | kept: SAFE for no-expiry, revoked, expired and disabled users; NOT SAFE for a live key with a future deadline or a session stored past its key's deadline; short ids only · **new:** the expected user count is mandatory, and a short, empty or padded snapshot is NOT SAFE · empty, non-object or wrongly shaped Admin answers are NOT SAFE · 18 kinds of incomplete or corrupted user rows (missing or bad id, unknown or missing status, pending, not `ready`, missing or bad `keys`, no keys, missing or bad session, active session without a valid deadline) are findings · corrupted keys (bad id, unknown status, unparseable, numeric or impossible deadline, several live keys) and duplicate users are findings, also for a disabled user · output holds only short ids or `(invalid)`: no label, full id or other input · CLI: exit 0 / 2 / 1, `--expect-users` required, input never echoed |

**Mutation check (R2).** Each change below was applied alone, the matching test file was run, and the source was restored (`git status` checked afterwards):

| Mutation | Result |
|---|---|
| runner: `validate` ignored | killed (1 test fails) |
| runner: a display failure counted as `ok` | killed (1) |
| runner: no `refresh_failed` hold | killed (2) |
| parser: a non-object 2xx accepted | killed (2) |
| rollback-check: no user-count check / no `registryState` check / no `no_keys` / no date round-trip / `expectedUsers` optional | all killed (2 / 1 / 1 / 1 / 2) |
| rollback-check: deadline findings also for rows that already have a finding | survived; equivalent: such a row already has a finding, so the verdict is NOT SAFE either way |

The R2 tests found one real defect in the first R2 draft: `Date.parse('2027-02-30T00:00:00Z')` rolls over to 2 March instead of failing, so an impossible deadline was accepted. The check now requires the parsed instant to round-trip to the same date and time.

**P2.6-R1 tests (16):**

**P2.6-R1 tests (16):**

| File | New tests | Covers |
|---|---|---|
| `tests/manager.test.mjs` | 9 | **1** delayed `/api/state`: locked until the refresh ends; clicks during the request and during the refresh send nothing; exactly one replace and one extra key · **2** two sequential attempts on the same displayed version → second 409 `version_conflict`, no extra key, and the page locks for a check · **3** Replace answer lost after the server acted → `unknown`, no retry (3 attempts sent nothing), no unlock before the check, the check sends no mutation and shows v1 → v2, unlock only after it · **4** 4xx = refused (no lock); 5xx = unknown; a failed check keeps the lock · **5** Create with an unknown outcome is not retried: one user · **6** Manager honours `expectedKeyVersion` (stale → 409; 0 / −1 / 1.5 / "1" → 400; nothing minted) · **7** the page embeds the tested runner verbatim, its script parses, it sends the seen version, and it has no `setBusy(false)` · **8** the DO adapter uses the seen version without reading state first · **9** browser resend: the first Replace succeeds and its answer is lost; the automatic resend gets 409; the page still locks; the check shows v1 → v2; exactly one rotation |
| `tests/access-v2-gateway.test.mjs` | 1 | runbook S2 exactly: anonymous `HEAD /style.css` with `Accept: */*` or no Accept → 401, empty body; HTML navigation to `/`, `/style.css` or a module → 302 `/login`; `/login` → 200, nonce CSP; all hardened |
| `tests/access-v2-do.test.mjs` | 1 | rollback compatibility: P2.6 writes only the pre-P2.6 columns and status values (no migration) and stores every session deadline at or before its key's deadline, so the pre-P2.6 check enforces it too |
| `tests/rollback-check.test.mjs` (new) | 5 (reworked in R2) | pre-rollback check: SAFE for no-expiry, revoked, expired and disabled users; NOT SAFE for a live key with a future deadline, or a session stored past its key's deadline; short ids only; bad input fails; CLI exit codes 0 / 2 / 1 |

**Mutation check (R1):** with the lock released before the refresh again, as in the first P2.6 version, test P2.6-R1 1 fails. The file was restored.

**P2.6 tests (18):**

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

**Staging build.** `npm run staging:dry-run`, re-run for R2 on 2026-10-27: preflight and `wrangler deploy --dry-run` PASS for the gateway and the Admin Worker. Nothing was uploaded.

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
| `manager/page.mjs` | TTL selector, status region, lock state, target-naming confirmations, same-label badge, short id, dates; R1: uses the runner, classifies refused vs unknown, reconcile panel, sends the seen key version; R2: embeds `parseApiResponse`, required fields per action, key validation, key box cleared on a display failure, `bad_state`, panel title per reason |
| `manager/mutationRunner.mjs` (R1, new) | one-at-a-time runner: lock until the refresh ends, no retry of unknown outcomes, read-only reconcile, explicit unlock; R2: `parseApiResponse`, `validate` / `discard`, `display_failed` and `refresh_failed` holds |
| `scripts/rollback-check.mjs` (R1, new) | read-only pre-rollback check over a sanitized `GET /admin/users` body; R2: fail-closed, mandatory `--expect-users`, strict row, key and session validation |
| `tests/rollback-check.test.mjs` (R1, new), `package.json` | its tests; added to `npm test`; R2: 9 tests |
| `tests/access-v2-do.test.mjs`, `tests/access-v2-admin.test.mjs`, `tests/access-v2-gateway.test.mjs`, `tests/manager.test.mjs`, `tests/access-v2.test.mjs` | 18 P2.6 tests + 11 R1 tests + 7 R2 tests (Manager) |
| `docs/VI-ATLAS-P2.6-ACCESS-HARDENING.md` | this report |

Not changed: `worker/v2/do/schema.mjs`, Wrangler configs, `scripts/deploy-staging.mjs`, Cloudflare Access settings, secrets, Atlas sources and design, `.site-dist`.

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
  B[feature/private-access-p2-6-hardening] --> T[npm test<br/>257/257]
  T --> CSP[CSP check<br/>66 pages, 0 violations]
  CSP --> DR[staging:dry-run<br/>gateway + admin PASS]
  DR --> PR["Draft PR 1<br/>base: feature/private-access-p2-5-manager-csp<br/>stacked, scoped diff"]
  PR --> FR{FRIDAY REVIEW}
  FR -->|changes| B
  FR -->|accept| GO{OWNER GO<br/>staging deploy}
  GO --> DEP[deploy-staging.mjs gateway/admin<br/>--deploy --confirm=staging-worker-name]
  DEP --> SV[Staging validation<br/>section 8]
  SV -->|fail| RC[rollback-check.mjs<br/>read-only]
  RC -->|SAFE or OWNER decision| RB[wrangler rollback<br/>to 6e0b2a62 / a51b5c13]
  SV -->|pass| FA{FRIDAY accept}
  FA --> M[Merge into feature/private-access-p2-5-manager-csp<br/>separate approval]
  M -.-> MAIN[P2.x chain → main<br/>separate approval]
  MAIN -.-> PROD[Production<br/>future, separate brief]
```

## 8. Staging validation proposal (🟡 needs OWNER GO; nothing below has been run)

**Preconditions**

- FRIDAY has accepted this PR.
- The OWNER gives "GO P2.6 staging".
- The current versions are recorded for rollback: gateway `6e0b2a62`, Admin `a51b5c13`.
- The pre-rollback check (8.3) has been run once, read-only, and its verdict recorded.

### 8.1 Steps

| Step | Who | Action | Pass criterion |
|---|---|---|---|
| S1 | Claude | `node scripts/deploy-staging.mjs gateway --deploy --confirm=vi-atlas-access-v2-staging`, then the same for `admin` with its staging name. Both go through preflight and dry-run first. | both deploy; the new version ids are recorded; deployment output is filtered (no e-mail) |
| S2 | Claude | Anonymous requests without a cookie, headers only (section 8.2) | exactly the table in 8.2 |
| S3 | OWNER | Open the Atlas with the existing v3 session or a v3 re-login on the bound device. Browse index, a module, a case, search and colour. DevTools console open. | Atlas works; **no CSP errors in the console**; v3 still `claimed`; no new key or device |
| S4 | Claude | Read-only `GET /admin/users` (sanitized script) | user `oiD3…` unchanged: `keyVersion` 3, v3 claimed, `expiresAt` null; user `2w8h…` unchanged |
| S5 | OWNER | Open the Manager (restart with the new code at the OWNER's instruction). Check the rows: short id, created date, v3, "no expiry". No click on Create or Replace. | the new UX renders; no actions taken |
| S6 *(optional, separate GO)* | OWNER, then Claude read-only | **Throwaway** staging user `p26-ttl-test`: the OWNER creates it in the Manager with a 1-day key and logs in from a separate browser profile. Claude never sees a key: it only reads the sanitized state. The OWNER then clicks **Revoke key** for that user. | before the revoke: key `expiresAt` ≈ creation + 24 h; session absolute ≤ key deadline. After the revoke: that profile gets 302 `/login` at once, and re-login gives 401. The timed expiry itself is proven by the local end-to-end test (a 2 s key closes a live Atlas session). **Cleanup:** Disable `p26-ttl-test`. `oiD3…` is untouched throughout. |

### 8.2 Expected anonymous responses (S2)

Each row is pinned by the gateway test *"P2.6-R1 runbook S2"*.

| Request (no cookie) | Expected | Notes |
|---|---|---|
| `curl -sI https://<staging-host>/style.css` (`HEAD`, curl's `Accept: */*`) | **401**, empty body | not an HTML navigation, so 401 rather than a redirect |
| `curl -s -o /dev/null -D - -H 'Accept: text/html' https://<staging-host>/` (HTML navigation) | **302**, `Location: https://<staging-host>/login` | the same for any protected path requested as HTML |
| `curl -sI https://<staging-host>/login` | **200**, `Content-Security-Policy: default-src 'none'; script-src 'nonce-…'; style-src 'nonce-…'; …` | a different nonce on a second request |
| **every response above** | `Strict-Transport-Security: max-age=31536000`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy: camera=(), …`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: private, no-store` | 401 and 302 also carry the Atlas CSP (`default-src 'self'; script-src 'self'; …; frame-ancestors 'none'`) |

Only the headers are printed, and no cookie is sent or stored. `<staging-host>` stands for the staging `workers.dev` host.

### 8.3 Rollback: conditions and the pre-rollback check

**Effect of a gateway rollback to pre-P2.6 (`6e0b2a62`).** The AccessUser Durable Object runs inside the gateway Worker, so its code rolls back too. That code was checked in base `09aeb59`.

| Protection | Pre-P2.6 code | Effect of the rollback |
|---|---|---|
| Expired key refused at login | yes | none |
| Stored session deadline enforced on every request (`now > session.expires_at`) | yes | **sessions opened under P2.6 stay capped at their key's deadline** (that deadline is what is stored; DO test *"P2.6-R1 rollback compatibility"*) |
| New sessions capped at the key's deadline | **no** | a login shortly before a limited key's deadline would get up to 12 h past it (it still needs activity at least every 30 min) |
| Per-request live-key check | **no** | revoke, replace, reset and disable still end the session directly, as before P2.6; only the expiry case loses its per-request check |
| Atlas and login CSP, HSTS, XFO, COOP, CORP, Permissions-Policy | **no** | back to `frame-ancestors 'none'` and the base headers |

**Data compatibility:**

- P2.6 changes no schema (`schema.mjs` is untouched) and writes only status values the old code knows (tested).
- Rollback and roll-forward need no migration.
- A roll-forward restores every protection from the next request onwards.

**Pre-rollback check, read-only.** `node scripts/rollback-check.mjs --expect-users=2 < users.json`:

- **Input:** the sanitized `GET /admin/users` body, which holds no secrets.
- **`--expect-users=<n>` is mandatory:** the number of users the OWNER knows exist (today 2). Without it the check refuses to run, so an empty or truncated Admin answer can never look complete.
- **Fail-closed (R2):** SAFE needs a complete, well-formed snapshot. Each of these is a finding, never a pass:
  - the body is not `{ "users": [ … ] }`, or the number of rows differs from `--expect-users`;
  - a row without a user object, a missing or malformed `userId`, a duplicate user, a status other than `active` / `disabled` (e.g. `pending`), or a `registryState` other than `ready`;
  - `keys` missing or not an array, or an empty key list;
  - a key with a missing or malformed `keyId`, an unknown status, or an `expiresAt` that is neither `null` nor a real UTC ISO instant (impossible dates such as 30 February included), or more than one live key;
  - the `session` field missing, malformed, of an unknown status, or active without a valid deadline.
- **Output:** shortened ids only (four characters and `…`), or `(invalid)` for a malformed id. No label, full id, digest or other input value is printed, and invalid input is never echoed.
- **Result:**
  - **SAFE** (exit 0): the snapshot is complete, no active user has a live key with a future deadline, and no active session is stored past its key's deadline.
  - **NOT SAFE** (exit 2): it lists every finding.
  - **Exit 1:** unusable input or arguments (not JSON, no `--expect-users`); treated as NOT SAFE.
- **Current state** (last read-only state, 2026-10-27 03:07 UTC): **SAFE is expected** with `--expect-users=2`. `oiD3…` is on v3 with no expiry, and `2w8h…` is disabled with its key revoked. This must be re-run right before any rollback.

**A rollback of the gateway to pre-P2.6 is permitted only if all of these hold:**

1. `rollback-check` reports **SAFE**. If it reports NOT SAFE, the OWNER first decides for each listed user: **Revoke key** or **Disable**, which also closes their sessions. Then the check is re-run until SAFE. If the OWNER instead accepts the risk, that decision is recorded in writing.
2. While rolled back, **no limited key is issued**: no Create or Replace with any lifetime other than "No expiry". The old DO would accept such a key, but would not cap its sessions.
3. The rollback uses `wrangler rollback` with `--config <file> --env staging`, and only to the recorded versions (`6e0b2a62`, `a51b5c13`).

**Admin rollback** (to `a51b5c13`):

- The pre-P2.6 Admin ignores `keyTtlSeconds` on replace-key, so a Replace asking for a lifetime would silently keep the inherited deadline. "No expiry" stays "no expiry", which weakens what the OWNER asked for.
- Therefore, while the Admin is rolled back, do not use Replace with a lifetime; restarting the Manager on pre-P2.6 code also avoids it.
- Create with a TTL still works, because the old Admin accepted it.
- Rolling back only the Admin needs no rollback-check, because session enforcement lives in the gateway.

**Rollback to any P2.6 or later version** has no conditions.

- **Stop rule:** any 5xx, CSP error on an Atlas page, or change to `oiD3…` → STOP. Run `rollback-check`, then roll back on OWNER instruction under the conditions above.

## 9. Risks and open points

| # | Point | Assessment |
|---|---|---|
| R1 | `style-src 'unsafe-inline'` remains, only for `style=` attributes | Low. Inline `<style>` is blocked by `style-src-elem`, and scripts never run inline. It can be removed if the swatches move to classes, which is an Atlas design change and out of scope. |
| R2 | HSTS sent on the staging `workers.dev` host | No new effect: `workers.dev` already enforces HTTPS. A production domain decides `includeSubDomains`/`preload` separately. |
| R3 | The busy lock is per Manager process and per tab | Two Manager processes or two tabs are not serialised by it. Replace stays protected by compare-and-swap on the version the OWNER saw (R1), so a second tab's stale Replace is refused; create is protected by `requestId`, as in P2.4. |
| R6 | An unknown outcome is not persisted across a page reload | Reloading signs out and clears the lock. The OWNER must still run the read-only check before acting. The page says so, but a reload cannot enforce it. |
| R7 | Pre-P2.6 gateway rollback weakens limited keys | Covered by the conditions and the read-only check in 8.3. Today no live limited key exists, so SAFE is expected. R2: the check fails closed on any incomplete or malformed snapshot and needs the expected user count. |
| R8 | A one-time key that did not reach the page (incomplete answer, display failure) is lost | By design it is never shown again and never stored. The check tells the OWNER whether the rotation or creation happened; a new key needs a deliberate Replace. |
| R4 | Local store: `keyTtlSeconds: null` on create means "store default" | The default is `null` (no expiry), so the behaviour matches DO mode unless a local store is started with a default TTL. Local dev only. |
| R5 | Sessions opened before deploy | They keep their stored deadline, but the live-key check applies from the first request after deploy, so no session can outlive an expired key. v3 has no expiry, so the OWNER's session is unaffected. |
