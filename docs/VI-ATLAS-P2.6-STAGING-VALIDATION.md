# VI Atlas · P2.6 Staging Validation · Final Freeze Report (S1–S5)

**Scope:** STAGING ONLY · one controlled deploy (S1) · read-only freeze check (S4) · OWNER checks S3/S5 and a final read-only verification (section 4.3) · documentation-only Git writes
**Reviewed code:** `93dede29171a89352cbfa077ef5b5a0cd0bcbd2c` (`fix(access): P2.6-R2 final safety edge cases …`)
**Branch:** `feature/private-access-p2-6-hardening` · **Draft PR #1**, stacked on `feature/private-access-p2-5-manager-csp` (not merged). This final update is a docs-only commit on the stacked O1 branch `feature/vi-atlas-guest-content-isolation` (Draft PR #8), so the PR #1 head stays at `7784f26`.
**Sources:** FRIDAY briefs P2.6-S1, P2.6-S4, S5 and the final read-only handoff (GitHub Issue #5) · next task INVITE-05 (GitHub Issue #6, not started)
**Date:** 2026-10-27 · all times UTC
**Result:** 🟢 **ACCEPT P2.6 STAGING** (section 7). Everything Claude could verify read-only is PASS: deployed versions, anonymous denial, security headers, nonce CSP, identity state of v3, no beta users, rollback-check SAFE, and the restarted Manager on backend `access` at `127.0.0.1:4176`. The two OWNER-side items that were open are now PASS (OWNER-observed): 0 CSP console errors in a signed-in walk (S3) and the P2.6 Manager display (S5).

No raw key, cookie, session or device token, owner token, Access client secret, account ID, e-mail or private page content appears here. IDs are shortened (`oiD3…`); the Workers host is written as `<subdomain>`. Workers version IDs and commit SHAs are not secret and are given in full.

## Status legend

| Mark | Meaning |
|---|---|
| 🟢 PASS | verified independently by Claude (Cloudflare read, Admin read or live HTTP) |
| 🔵 PASS (code) | follows from the deployed code plus a verified state; not observed directly |
| 🟣 OWNER-REPORTED | the OWNER's statement or observation (status only); not independently proven |
| 🟡 UNVERIFIED | no evidence yet; not counted as PASS (none left open) |
| 🔴 FAIL / ⛔ BLOCKED | none in this report |

## 1. Summary by step

| Step | What | Result | Status |
|---|---|---|---|
| S1 | Read-only precheck, rollback safety, one guarded deploy of Gateway and Admin | Baseline matched (2 users); rollback-check SAFE; both Workers deployed once through `scripts/deploy-staging.mjs` (preflight → dry-run → deploy) | 🟢 |
| S2 | Anonymous, cookieless access and headers | HTML → `302 /login`; assets, JSON and raw Markdown → `401` (24-byte body); `/login` → `200` with a fresh nonce CSP; HSTS and all security headers on every response; `private, no-store`; no `Set-Cookie`; no 5xx | 🟢 |
| S3 | Authorized walk by the OWNER with v3 | OWNER logged in at 05:47:04 with v3 on the bound device; the site "generally works". Later signed-in walk during the O1 check with Console "Keep log" on: **0** "Refused to …" CSP lines | 🟣 PASS (OWNER-run) |
| S4 | Final freeze: versions, identity state, beta inventory, anonymous re-check | Versions unchanged since S1; v3 claimed, no expiry; device unchanged; exactly 2 users, no `beta-0x`; rollback-check SAFE | 🟢 |
| S5 | P2.6 Manager display | Old pre-P2.6 Manager stopped; P2.6 Manager restarted by the OWNER through the established launcher; listener `127.0.0.1:4176`, backend `access` (section 4.3). OWNER: 2 rows with short IDs and created dates, `oiD3…` v3 · no expiry · bound, `2w8h…` disabled, TTL selector 1 / 7 / 30 / 90 days / no expiry; nothing clicked | 🟢 process · 🟣 PASS (OWNER-observed UI) |
| Final | Read-only verification after S5 (12:49) | Versions `c0e99033` (Gateway, after O1-S1) / `c9e1ed4c` (Admin) at 100%, 1 account; 2 users, v3 untouched; only one new OWNER sign-in; rollback-check SAFE | 🟢 |

## 2. Infrastructure and deployment

### 2.1 Versions (Cloudflare `deployments list`, read at 08:30:56)

| Worker | Before S1 (100%) | After S1 (100%) | Deployed at | Now | Status |
|---|---|---|---|---|---|
| Gateway `vi-atlas-access-v2-staging` | `6e0b2a62-5d82-4462-b30b-07a016a0ffdb` ("P2.5-S1: activate gateway secret version") | `8d4b2b43-e6ad-43db-99e7-c7c6a74a6007` | 05:28:05.135 | `8d4b2b43…` at 100%, latest deployment | 🟢 |
| Admin `vi-atlas-access-admin-staging` | `a51b5c13-31c9-4eb0-aa78-64e0e311716a` ("P2.5-S1: activate admin secret version") | `c9e1ed4c-f1b4-43fe-b4b3-ad4b9705a67d` | 05:28:40.755 | `c9e1ed4c…` at 100%, latest deployment | 🟢 |

- **Version IDs and deploy times** are independently verified from Cloudflare. No deployment, rollback or secret change happened after 05:28:40 until O1-S1.
- **After P2.6 (O1-S1, separate OWNER GO):** one guarded Gateway-only deploy at 10:48:22.464 moved the Gateway from the P2.6 version `8d4b2b43…` to **`c0e99033-5052-4247-ac97-ebf8381c22dd`** (same Worker code, guest-only static assets; see `VI-ATLAS-O1-STAGING-VALIDATION.md`). Admin was not redeployed. The table above keeps the historical P2.6 versions.
- **Final read (12:49, `deployments list`, no deploy):** Gateway latest deployment `c0e99033…` at 100%, Admin latest deployment `c9e1ed4c…` at 100%, nothing newer; one logged-in account. 🟢
- **The deployed source** is `93dede2` with a clean working tree, as checked by Claude at the S1 precheck (05:26) and recorded in the deploy logs. Cloudflare does not record the Git SHA, so this link is **operator-reported** (by Claude as operator), not proven by Cloudflare.
- **Cloudflare account:** `wrangler whoami` shows one logged-in account, the same as at S1 (compared, not printed).
- **Gateway upload:** 8 changed static assets uploaded, 195 already present. The 8 are the P2.5/P2.6 reports that the Atlas build copies from `docs/` (observation O-1).
- **Git:** at S4, HEAD = `origin/feature/private-access-p2-6-hardening` = `93dede2`, clean; PR #1 Draft, open, base `feature/private-access-p2-5-manager-csp`.

### 2.2 Rollback safety

| When | Input | Result |
|---|---|---|
| S1 before deploy (≈05:27) | sanitized Admin snapshot, `--expect-users=2` | SAFE, exit 0, 0 findings |
| S1 after deploy (05:28:55) | snapshot byte-identical to the one before | SAFE, exit 0 |
| S4 (08:31:46) | fresh snapshot, `--expect-users=2` | SAFE, exit 0, `checkedUsers 2`, 0 findings |
| Final (12:49:01) | fresh snapshot, `--expect-users=2` (count from the independent baseline) | SAFE, exit 0, 0 findings |

SAFE holds today only because no active user has a key with a deadline. It concerns key deadlines only: a Gateway rollback to the pre-O1 version `8d4b2b43…` would re-expose the internal documents to every signed-in user, so it is not recommended for content reasons. See section 6 for INVITE-05.

## 3. Anonymous access (S2 at 05:28:19, re-checked in S4 at 08:31:44)

No cookie was sent or kept. Only status, body length and header presence were recorded; nonces were compared, never stored.

| Request (cookieless) | Before P2.6 (05:27:33) | After (S2 and S4) | Status |
|---|---|---|---|
| `GET /` · `/modules/color.html` · `/research.html` · `/read/docs/…html` (HTML navigation) | 302 `/login` | 302 `/login`, empty body | 🟢 |
| `GET /raw/docs/VI-ATLAS-P2.6-ACCESS-HARDENING.md` (HTML navigation) | — | 302 `/login`, empty body | 🟢 |
| `HEAD /style.css` · `GET /app.js` · `/search-index.json` · `/raw/docs/…md` | 401 | 401, 24-byte error body, no private content | 🟢 |
| `GET /admin/users` on the gateway | 401 | 401 | 🟢 |
| `GET /login` ×2 | 200, Atlas CSP, no nonce | 200, nonce CSP, nonce present in the HTML, **fresh nonce per response** | 🟢 |
| `POST /auth/login {}` (S2 only) | 403 | 403 | 🟢 |
| Admin `/` and `/admin/users` without Access credentials (S2) | 403 | 403, no redirect | 🟢 |

**Headers on every gateway response after P2.6:**

| Header | Before | After |
|---|---|---|
| `Content-Security-Policy` | Atlas CSP only | Atlas CSP; `/login` gets the nonce CSP below |
| `Strict-Transport-Security` | — | `max-age=31536000` |
| `X-Frame-Options` | — | `DENY` |
| `Cross-Origin-Opener-Policy` / `Cross-Origin-Resource-Policy` | — | `same-origin` / `same-origin` |
| `Permissions-Policy` | — | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| `X-Content-Type-Options`, `Referrer-Policy` | present | present |
| `Cache-Control` | — | `private, no-store` (no public caching of denials or the login page) |
| `Set-Cookie` on anonymous responses | — | none |

- **Login CSP:** `default-src 'none'; script-src 'nonce-…'; style-src 'nonce-…'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
- **Atlas CSP:** `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; style-src-elem 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`

## 4. Identity state (sanitized Admin reads)

Read through the Manager's own Access backend and the existing service-token files, whose values were never printed. Only whitelisted, non-secret fields were kept.

### 4.1 Before and after

| Field | S1 before deploy (05:26) | S4 (08:31:46) | Status |
|---|---|---|---|
| Users | 2: `oiD3…` active, `2w8h…` disabled | the same 2 (created 2026-10-26 19:27:49 / 19:27:48) | 🟢 |
| `beta-01` … `beta-05` | none | none | 🟢 |
| `oiD3…` `keyVersion` | 3 | 3 | 🟢 |
| `oiD3…` keys | `14G-…` v1 revoked · `wpHz…` v2 revoked · `gGeQ…` v3 claimed | unchanged; no new key | 🟢 |
| v3 `claimedAt` / `expiresAt` | 03:00:51.099 / `null` | 03:00:51.099 / `null` | 🟢 |
| Device | claimed, `boundAt` 03:00:51.099 | unchanged | 🟢 |
| `lastLoginAt` | 03:00:51.099 | **05:47:04.109** (the OWNER's S3 login) | 🟢 expected |
| Session | none | one record: created 05:47:04.109, absolute expiry 17:47:04.109 (= login + 12 h, uncapped because v3 has no expiry), `lastSeenAt` 05:47:04.109 | 🟢 |
| `2w8h…` | disabled, key `lIWr…` v1 revoked, no device, no session | unchanged | 🟢 |

The only differences between S1 and S4 are those of one OWNER login: `lastLoginAt`, the user's `updatedAt` and the new session record. A field-by-field diff found nothing else.

### 4.2 Checks against the signed-off checkpoint (P2.5-R1)

- **v3 `gGeQ…`:** created 03:00:29.004 and claimed 03:00:51.099, the same values as in `VI-ATLAS-P2.5-R1-ROTATION-RESULT.md`. 🟢
- **Device:** `boundAt` is still 03:00:51.099, so there was no reset and no rebind. 🟢
- **The 05:47 session is on the expected device.** 🔵 For a claimed key, `authenticate` refuses any other device (`device_mismatch`) and binds nothing new. The Admin view does not expose session device IDs, so this is inferred from the code plus the unchanged `boundAt`.
- **There is only one session.** 🔵 The model holds one `activeSessionId` per user, and Admin reports a single session.
- **The session has lapsed by idle time, as expected.** 🟢 It is past its idle limit: last seen 05:47:04 plus 30 min means it lapsed at 06:17:04. The record still says `active`, but the gateway's `validateSession` refuses it once the idle limit has passed. Per the S4 brief, this is **not** a failed login.

### 4.3 Final read-only verification after S5 (12:49)

**Manager process (🟢, metadata only).** No environment block, token or credential file was read.

| Check | Observed | Status |
|---|---|---|
| Old Manager | the pre-P2.6 process (started 2026-10-26 18:19:48, served no TTL selector) was identified by command line, parent launcher and listener, then stopped; nothing else was stopped | 🟢 |
| New Manager | a new `node manager/server.mjs` process, started 12:25:31, child of the established `VI-Access-Manager.ps1` launcher window | 🟢 |
| Code | the checkout serves `manager/` identical to P2.6 `7784f26` (0 files differ), clean tree | 🟢 |
| Listener | `127.0.0.1:4176` only; 0 non-loopback listeners | 🟢 |
| Backend | the launcher sets `MANAGER_BACKEND=access` and removes any token-file override; the page reads "Storage: Durable Objects via https://vi-atlas-access-admin-staging.`<subdomain>`.workers.dev (Cloudflare Access)"; no local JSON store is named | 🟢 |
| Page | nonce CSP; `key-ttl` selector with 1 day / 7 days / 30 days (default) / 90 days / No expiry | 🟢 |

**Identity (🟢).** A fresh sanitized Admin read through the same Access backend at 12:49:01, compared field by field (46 fields) with the O1-S1 post-deploy snapshot (10:49:27):

| Field | Observed | Status |
|---|---|---|
| Users | 2 total: `oiD3…` active, `2w8h…` disabled; no `beta-01…05` | 🟢 |
| `oiD3…` keys | `keyVersion` 3; `14G-…` v1 revoked, `wpHz…` v2 revoked, `gGeQ…` v3 claimed 03:00:51.099, `expiresAt` null; no new key or claim | 🟢 |
| `oiD3…` device | claimed, `boundAt` 03:00:51.099 unchanged; no reset | 🟢 |
| `2w8h…` | disabled, `lIWr…` v1 revoked, no device, no session; unchanged | 🟢 |
| Changed fields | only 5, all from one OWNER Atlas sign-in at 12:25:06.233: `lastLoginAt`, the user's `updatedAt`, and the session record (created, `lastSeenAt`, absolute expiry = login + 12 h) | 🟢 expected |

The sign-in is legitimate activity, not drift: v3 is already claimed, so `authenticate` only accepts the bound device, and `boundAt` did not change. 🔵 The session replaced the earlier one, as the model keeps one active session per user.

## 5. Evidence matrix

| ID | Check | Evidence | Time | Source | Status |
|---|---|---|---|---|---|
| E1 | Clean tree at reviewed SHA | HEAD = origin = `93dede2`, clean | 05:26 / 08:30 | git | 🟢 |
| E2 | One Cloudflare account, logged in | `whoami` compared, not printed | 05:26 / 08:30 | Wrangler | 🟢 |
| E3 | Baseline 2 users before deploy | sanitized snapshot | 05:26 | Admin | 🟢 |
| E4 | Rollback-check SAFE before deploy | exit 0, 0 findings | ≈05:27 | script | 🟢 |
| E5 | Guarded deploy, Gateway | preflight + dry-run PASS → `8d4b2b43` | 05:28:05 | deploy script + Cloudflare | 🟢 |
| E6 | Guarded deploy, Admin | preflight + dry-run PASS → `c9e1ed4c` | 05:28:40 | deploy script + Cloudflare | 🟢 |
| E7 | State unchanged by deploy | snapshot byte-identical, SAFE | 05:28:55 | Admin + script | 🟢 |
| E8 | Anonymous denial and headers | 13 requests, section 3 | 05:28:19 | HTTP | 🟢 |
| E9 | Admin closed without Access | 403 | 05:28:55 | HTTP | 🟢 |
| E10 | OWNER login with v3 on bound device | `lastLoginAt` 05:47:04, `boundAt` unchanged | 05:47:04 | Admin | 🟢 |
| E11 | Site works for the OWNER | "generally works" | after 05:47 | OWNER | 🟣 |
| E12 | No CSP violations in an authorized browser walk | 0 "Refused to …" lines, Console "Keep log" on | during the O1 signed-in check (before 11:41) | OWNER | 🟣 |
| E13 | P2.6 Manager display | 2 rows, short IDs, created dates, v3 · no expiry · bound, disabled user, TTL selector; nothing clicked | after 12:25 | OWNER | 🟣 |
| E14 | No version drift after S1 | latest deployments are E5/E6, 100% | 08:30:56 | Cloudflare | 🟢 |
| E15 | Anonymous re-check incl. raw Markdown | 12 requests, section 3 | 08:31:44 | HTTP | 🟢 |
| E16 | v3 untouched, no beta users, no drift | section 4 | 08:31:46 | Admin | 🟢 |
| E17 | Rollback-check SAFE at freeze | exit 0, 0 findings | 08:31:46 | script | 🟢 |
| E18 | New P2.6 Manager on backend `access`, localhost only | process metadata, listener, page label and TTL markup (section 4.3) | ≈12:45 | OS + HTTP | 🟢 |
| E19 | Versions after O1-S1, no drift | Gateway `c0e99033…`, Admin `c9e1ed4c…`, 100%, 1 account | 12:49 | Cloudflare | 🟢 |
| E20 | Identity after S5 | 2 users, v3 untouched, device unchanged, no beta users; only one OWNER sign-in changed | 12:49:01 | Admin | 🟢 |
| E21 | Rollback-check SAFE, final | exit 0, 0 findings | 12:49:01 | script | 🟢 |

**Negative results:** every anonymous request was denied as designed, with no private body, no `Set-Cookie`, no public caching and no 5xx. Admin refused requests without Access credentials.

**Authorized results:** v3 logins on the bound device succeeded (E10, E20). Inside a session the OWNER saw no CSP errors (E12), and in the O1 check the old internal URLs returned 404 and the guest pages loaded.

## 6. Limitations and observations

- **L-1 · S3 CSP coverage (resolved, 🟣).** The CSP itself was verified on live responses (section 3), and locally 66 of 66 Atlas pages loaded under it with 0 violations (P2.6 report). The browser console check during an authorized walk on staging was run by the OWNER: 0 "Refused to …" lines. Claude did not use the OWNER's browser session; this is the OWNER's status report.
- **L-2 · S3 walk was short.** The gateway refreshes `lastSeenAt` at most once a minute. `lastSeenAt` equals the login time, so no authorized request arrived 60 s or more after login. The OWNER's walk therefore covered roughly the first minute, which supports treating S3 as a functional smoke and not as all-path coverage.
- **L-3 · S5 Manager (resolved).** The pre-P2.6 Manager was stopped and the OWNER restarted it through the established launcher, then signed in with the new owner token privately. Claude verified the process, listener and backend (section 4.3) but never saw the token or the signed-in Manager page; the UI rows are the OWNER's observation (🟣).
- **L-4 · Deployed-SHA link.** Cloudflare stores version IDs, not Git SHAs. The `93dede2` → `8d4b2b43` / `c9e1ed4c` link rests on the S1 precheck and the deploy logs.
- **O-1 · Internal reports are in the private Atlas.** `build-site` copies `docs/` into the Atlas: `raw/docs/*.md`, `read/docs/*.html`, `research.html`, `search-index.json`. Authenticated users can therefore read the P2.5 and P2.6 access reports, and soon this one. A scan of all 203 built files found no full user or key ID, subdomain or e-mail; the only 32-hex strings are commit SHAs. This matters before INVITE-05, because guests would see the access architecture. **Resolved by O1** (Issue #7, PR #8): a deny-by-default guest manifest, deployed as Gateway `c0e99033…`; signed in, all 12 formerly published internal URLs return 404 (`VI-ATLAS-O1-STAGING-VALIDATION.md`, ACCEPT O1 STAGING).
- **O-2 · Rollback after INVITE-05.** INVITE-05 (Issue #6) plans keys with a 30-day pilot TTL. A pre-P2.6 Gateway does not enforce key deadlines, so once such a key exists a Gateway rollback is **generally NOT SAFE**: an expired guest key would keep working. `rollback-check` reports this as `limited_live_key` and `session_outlives_key`. Re-run it, and decide again, before any rollback after issuance.

## 7. Recommendation

**🟢 ACCEPT P2.6 STAGING.** Both OWNER-side steps that were missing came back clean, and the final read-only verification found no drift:

1. **S3 CSP console:** 0 "Refused to …" lines during a signed-in walk (🟣 OWNER-run).
2. **S5 Manager display:** the P2.6 Manager runs on backend `access` at `127.0.0.1:4176` (🟢), and the OWNER saw the expected 2 rows, v3 · no expiry and the TTL selector without clicking anything (🟣).
3. **Final read (12:49):** versions `c0e99033…` / `c9e1ed4c…` at 100% on one account; 2 users, v3 untouched, device unchanged, no beta users; rollback-check SAFE (🟢).

**Still on HOLD:** production, merging PR #1 / PR #8, P3 and INVITE-05. INVITE-05 (#6) needs FRIDAY's review and a separate OWNER `GO INVITE-05` for five distinct 30-day staging keys; after issuance, re-run `rollback-check` before any rollback (O-2). No keys or users were created in S1–S5.

## 8. Diagrams

### 8.1 Security Decision Flow (deployed gateway, as validated)

```mermaid
flowchart TD
  R["Request to Gateway"] --> H["Every response:<br/>CSP · HSTS · XFO DENY · COOP/CORP same-origin<br/>Permissions-Policy · nosniff · Referrer-Policy<br/>Cache-Control private, no-store"]
  H --> L{"Path is /login?"}
  L -->|"yes"| LP["200 login page<br/>fresh nonce CSP per response"]
  L -->|"no"| C{"Session cookie present<br/>and validateSession OK?"}
  C -->|"no"| N{"HTML navigation?"}
  N -->|"yes"| R302["302 → /login<br/>(S2/S4: index, module, research, read/docs, raw .md)"]
  N -->|"no"| R401["401, 24-byte body<br/>(S2/S4: css, js, search-index, raw .md, /admin/users)"]
  C -->|"yes"| V{"Session active, within 12 h absolute<br/>and 30 min idle, user active,<br/>one live key, claimed, unexpired?"}
  V -->|"no"| N
  V -->|"yes"| T["touch lastSeenAt (≤ 1 per minute)"] --> A["Serve private Atlas asset<br/>under Atlas CSP"]
  subgraph S4["S4 state of v3 (oiD3…)"]
    K["gGeQ… v3 claimed · expiresAt null<br/>device bound 03:00:51 · session lapsed by idle 06:17:04"]
  end
```

### 8.2 Deployment / Validation Pipeline (S1–S5)

```mermaid
flowchart LR
  P["S1 precheck<br/>SHA 93dede2 clean · 1 account<br/>versions 6e0b2a62 / a51b5c13<br/>2 users baseline"] --> RC1{"rollback-check<br/>--expect-users=2"}
  RC1 -->|"NOT SAFE"| STOP["STOP · OWNER decides<br/>no automatic rollback"]
  RC1 -->|"SAFE"| G["Gateway: preflight → dry-run → deploy<br/>8d4b2b43 (05:28:05)"]
  G --> A["Admin: preflight → dry-run → deploy<br/>c9e1ed4c (05:28:40)"]
  A --> S2["S2 anonymous + headers<br/>302 / 401 / 200 nonce · HSTS"]
  S2 -->|"5xx, leak or CSP error"| STOP
  S2 --> S3["S3 OWNER login v3<br/>05:47:04 · functional (owner-reported)<br/>CSP console: 0 Refused (OWNER-run)"]
  S3 --> S4["S4 freeze (read-only)<br/>no drift · v3 untouched · no beta users<br/>rollback-check SAFE"]
  S4 --> S5["S5 Manager display<br/>restarted via launcher · backend access<br/>127.0.0.1:4176 · OWNER-observed PASS"]
  S5 --> F["Final read-only (12:49)<br/>c0e99033 / c9e1ed4c · 2 users<br/>v3 untouched · SAFE"]
  F --> D{"S3 console + S5 clean,<br/>no drift?"}
  D -->|"yes"| ACC["ACCEPT P2.6 STAGING"]
  D -.->|"no / missing"| HOLD["HOLD"]
  ACC -.->|"separate OWNER GO"| INV["INVITE-05 (Issue #6)<br/>beta-01…05, 30 d TTL<br/>rollback becomes NOT SAFE"]
```

## 9. What was and was not done

- **Done:** one controlled staging deploy of Gateway and Admin (S1); read-only Cloudflare, Admin and HTTP checks (S1, S2, S4, final); stopping the verified pre-P2.6 Manager process for S5; this report.
- **Not done:** no further P2.6 deploy (the later Gateway deploy is O1-S1, under its own GO), rollback, revert or secret change; no key created, replaced or revoked; no device reset; no user, session or beta account created or changed; no login on the OWNER's behalf; no owner token or credential file read; no Manager mutation clicked; no production change; no merge; no Worker code change.
