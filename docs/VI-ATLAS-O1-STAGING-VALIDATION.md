# VI Atlas · O1-S1 Staging Gateway Deploy · Validation Report

**Scope:** STAGING GATEWAY ONLY. This was one guarded deploy. Admin was not deployed, and there was no merge, no rollback, no users or keys, and OWNER v3 was not touched.
**Authorisation:** OWNER GO "O1 STAGING GATEWAY ONLY" (GitHub Issue #7, FRIDAY procedure A–D)
**Deployed code:** `8f0c4072ce0b24db9a6ebdd4c6647483f7fda761` on `feature/vi-atlas-guest-content-isolation` (Draft PR #8, stacked on P2.6 `7784f26`)
**Date:** 2026-10-27 · all times UTC
**Result:** 🟢 **ACCEPT O1 STAGING.** The deploy and all read-only checks passed. The OWNER then ran the signed-in check on the bound device (section 5): all 12 old internal URLs return 404, the guest corpus loads, and research and search hold no internal entry. **INVITE-05 is still on HOLD**, because it also needs S5 from Issue #5 and a separate `GO INVITE-05`.

No raw key, cookie, session or device token, owner token, account ID, e-mail, Workers subdomain or full private ID appears here. IDs are shortened.

## Status legend

| Mark | Meaning |
|---|---|
| 🟢 PASS | verified by Claude: Cloudflare read, Admin read, live HTTP or the local runtime |
| 🟣 PASS (OWNER-run) | status-only output of a fixed check script that the OWNER ran in the signed-in tab on the bound device; Claude did not observe it directly |
| 🔴 FAIL | none |

## 1. Summary

| Step | Result | Status |
|---|---|---|
| A. Read-only precheck | All matched: SHA, PR, account, Worker names, versions, users, rollback-check SAFE, 269/269 tests, dry-run, 175-file guest corpus | 🟢 |
| B. One gateway deploy | `8d4b2b43` → **`c0e99033-5052-4247-ac97-ebf8381c22dd`** (10:48:22). Admin still `c9e1ed4c…` | 🟢 |
| C1. Anonymous matrix | 69 requests across the 12 formerly published internal URLs and 11 guest paths, 0 unexpected. `/login` serves a fresh nonce | 🟢 |
| C2. Authenticated 404 for old internal URLs | Live, signed in: **12 / 12 return 404**. The local Workers runtime test on the same build agrees | 🟣 |
| C3. Guest corpus works when signed in | Live, signed in: **7 / 7 pages end in 200** on the canonical same-origin URL (after the expected `.html` → extensionless redirect), none at `/login`; `/research.html` and `/search-index.json` are CLEAN | 🟣 |
| C4. Identity state after deploy | Byte-identical to the pre-deploy snapshot; rollback-check SAFE | 🟢 |

## 2. Precheck (A), 10:46:38–10:48:13

| # | Check | Expected | Observed | Status |
|---|---|---|---|---|
| A1 | Branch / SHA / tree | `8f0c407…` clean | HEAD = origin = `8f0c4072…`, 0 changes. Commits since `7784f26`: `41e6c3a`, `b9232b0`, `8f0c407` only | 🟢 |
| A1 | PR #8 | Draft, base P2.6 at `7784f26` | Draft, open, base `feature/private-access-p2-6-hardening` = `7784f261…` | 🟢 |
| A1 | Worker / config drift | none | `worker/`, wrangler configs, `manager/` and `deploy-staging.mjs` are unchanged since `7784f26` | 🟢 |
| A2 | Cloudflare | one account, logged in | 1 account, logged in (compared, not printed) | 🟢 |
| A2 | Live versions | Gateway `8d4b2b43…`, Admin `c9e1ed4c…`, 100% each | as expected; no deployment after 05:28:40 | 🟢 |
| A3 | Users | 2: OWNER active v3 claimed, `expiresAt` null, device bound; second disabled; no beta users | exactly this (section 6); the snapshot is identical to the P2.6-S4 snapshot | 🟢 |
| A4 | rollback-check `--expect-users=2` | count taken from the independent baseline; exit 0 SAFE | SAFE, exit 0, 0 findings | 🟢 |
| A5 | `npm test` | all pass | **269 / 269** | 🟢 |
| A5 | `npm run staging:dry-run` | PASS, nothing uploaded | gateway and admin PASS | 🟢 |
| A5 | Guest corpus | 175 files, tripwire 0, internal docs absent | 175 files; tripwire 0 hits; `read/docs` and `raw/docs` hold only the 9 / 8 guest research files (no raw provenance); no internal names in search or research | 🟢 |

## 3. Deploy (B)

- **Command:** `node scripts/deploy-staging.mjs gateway --deploy --confirm=vi-atlas-access-v2-staging`, run **once** from 10:48:13 to 10:48:23.
- **Guard:** the guard ran its own preflight (PASS), a fresh build (30 documents, 202 search records) and a dry-run (PASS, nothing uploaded) before uploading.
- **Upload:** 175 asset files. Wrangler reported 191 entries: 175 files plus 16 directories. 57 were new or modified and 118 were already present.

| Worker | Before (100%) | After (100%) | Created |
|---|---|---|---|
| Gateway `vi-atlas-access-v2-staging` | `8d4b2b43-e6ad-43db-99e7-c7c6a74a6007` | **`c0e99033-5052-4247-ac97-ebf8381c22dd`** | 10:48:22.464 |
| Admin `vi-atlas-access-admin-staging` | `c9e1ed4c-f1b4-43fe-b4b3-ad4b9705a67d` | `c9e1ed4c-f1b4-43fe-b4b3-ad4b9705a67d` (not deployed) | 05:28:40.755 |

The output was unambiguous: one "Current Version ID". The live deployment list afterwards shows `c0e99033…` at 100% as the latest gateway deployment.

## 4. Anonymous matrix (C1), 10:49:47

Requests carried no cookie. Only status, location, body length and header presence were recorded.

| Group (paths) | HTML navigation | `Accept: */*` | `HEAD` (no Accept) |
|---|---|---|---|
| 12 formerly published internal URLs (list in section 5) | 12 × 302 `/login` | 12 × 401 | 12 × 401 |
| 11 guest paths: `/`, `/modules/color.html`, `/cases/doom.html`, `/research.html`, `/search.html`, `/search-index.json`, `/read/docs/provenance.html`, `/read/docs/theory.html`, `/sources.html`, `/raw/cases/arknights.md`, `/style.css` | 11 × 302 `/login` | 11 × 401 | 11 × 401 |
| `/login` ×2 | 200, nonce CSP, nonce present in HTML, fresh per response | | |

- **Every response** carried the CSP, HSTS, XFO, COOP, CORP, Permissions-Policy, nosniff and Referrer-Policy, plus `private, no-store`.
- **Denial bodies** were at most 64 bytes, with no `Set-Cookie` and no 5xx.
- **Before the deploy** (10:48:13, old gateway) the same paths gave the same 302/401 answers. The anonymous behaviour did not change.
- A first run of the probe flagged the 23 HEAD rows only because the probe expected 302 for HEAD. The runbook (P2.6-R1) specifies 401 for a HEAD without an HTML Accept, so the expectation was corrected and the probe re-run. No gateway behaviour was involved.

## 5. Authenticated checks (C2, C3): PASS (OWNER-run)

Claude has no session and must not create a user, issue a key, use the OWNER's key or read cookies. These checks were therefore run by the OWNER, signed in with v3 on the bound device after a fresh sign-in.

**Method.** The OWNER pasted a fixed, reviewed script into the DevTools console of the signed-in Atlas tab. It made same-origin `fetch` requests only (no navigation, no cookie access, no mutation) and printed one status line per path. For the two index files it printed only CLEAN or the list of matched internal names, never document text. Claude reviewed the script before it ran and received the summary below, status only.

| Check | Expected | OWNER-reported result | Status |
|---|---|---|---|
| C2 | the 12 paths below return 404 | **12 / 12 PASS** (404) | 🟣 |
| C3 | the 7 guest pages below end in 200 on the canonical same-origin URL; the only redirect is the expected `.html` → extensionless one, never to `/login` | **7 / 7 PASS** | 🟣 |
| C3 | `/research.html` has no `VI-ATLAS`, `private-access` or other internal entry | **CLEAN** | 🟣 |
| C3 | `/search-index.json` has no internal report | **CLEAN** | 🟣 |
| S3 (#5) | browser console during the signed-in session | **0** "Refused to" CSP lines | 🟣 |

The OWNER was not asked for, and did not send, any cookie, token, header or page text.

**C2. Must be 404 (no document text).** These URLs were published before O1:

| # | Path |
|---|---|
| 1 | `/read/docs/VI-ATLAS-P2.6-ACCESS-HARDENING.html` |
| 2 | `/raw/docs/VI-ATLAS-P2.6-ACCESS-HARDENING.md` |
| 3 | `/read/docs/VI-ATLAS-P2.5-FINAL-VALIDATION.html` |
| 4 | `/raw/docs/VI-ATLAS-P2.5-R1-ROTATION-RESULT.md` |
| 5 | `/read/docs/private-access-v2.html` |
| 6 | `/raw/docs/private-access.md` |
| 7 | `/read/docs/atlas-prototype-report.html` |
| 8 | `/read/site/README.html` |
| 9 | `/raw/README.md` |
| 10 | `/raw/schemas/cases.schema.json` |
| 11 | `/assets/manifest.json` |
| 12 | `/raw/docs/provenance.md` |

**C3. Must work.**
- **Pages (7):** the index, one module, one case, `/research.html`, `/read/docs/provenance.html`, `/read/docs/theory.html` and `/sources.html`.
- **Research list:** `/research.html` shows no `VI-ATLAS` or `private-access` entry.
- **Search:** `/search-index.json` holds no internal report, so searching for `P2.6`, `Cloudflare` or `staging` cannot find one.

**Local evidence on the same build (🟢):**
- **Runtime test:** `tests/access-v2-gateway.test.mjs` "O1-P01" runs the real gateway and Static Assets in Wrangler's local runtime with this `.site-dist`. For a signed-in user, all 12 URLs return 404 with a tiny body and `private, no-store`; guest Markdown is still served.
- **Build tests:** `tests/guest-content.test.mjs` checks that search, research and links hold no internal entry.

**Under Issue #5:** S3 (the browser CSP console during a signed-in walk) is answered above and recorded in the P2.6 staging report. S5, the restarted P2.6 Manager display, is tracked there.

## 6. Identity state (C4)

| Field | Before deploy (10:46:59) | After deploy (10:49:27) | Status |
|---|---|---|---|
| Users | 2: `oiD3…` active, `2w8h…` disabled | same | 🟢 |
| Beta users (`beta-01…05`) | none | none | 🟢 |
| `oiD3…` keys | `14G-…` v1 revoked · `wpHz…` v2 revoked · `gGeQ…` v3 claimed (03:00:51.099), `expiresAt` null | same | 🟢 |
| `oiD3…` device | claimed, bound 03:00:51.099 | same | 🟢 |
| `oiD3…` session | the 05:47:04 session; it lapsed by idle time at 06:17 (record still `active`) | same | 🟢 |
| `2w8h…` | disabled, `lIWr…` v1 revoked, no device | same | 🟢 |
| rollback-check `--expect-users=2` | SAFE, 0 findings | SAFE, 0 findings | 🟢 |

The two sanitized snapshots are byte-identical, and both are identical to the P2.6-S4 freeze snapshot.

## 7. Rollback position

The key-deadline check stays **SAFE**, because no active key has a deadline. A gateway rollback to `8d4b2b43` would still **re-expose the 12 internal documents** to every signed-in user, so it is **not recommended** for content reasons. Any rollback remains an OWNER decision, and Claude did not roll back.

## 8. Pipeline

```mermaid
flowchart LR
  A["A. Precheck (read-only)<br/>SHA 8f0c407 clean · PR #8 Draft<br/>1 account · 8d4b2b43 / c9e1ed4c<br/>2 users · v3 claimed · SAFE<br/>269/269 · dry-run · 175 files"] -->|"all PASS"| B["B. ONE gateway deploy<br/>guarded preflight → build → dry-run → upload<br/>57 new + 118 present = 175 assets<br/>→ c0e99033 (10:48:22)"]
  A -.->|"any mismatch"| STOP["STOP · no upload"]
  B --> C1["C1. Anonymous matrix<br/>69 requests · 302 / 401 · 0 unexpected<br/>fresh login nonce · headers"]
  B --> C4["C4. Identity after deploy<br/>byte-identical · SAFE<br/>Admin still c9e1ed4c"]
  C1 --> C2["C2/C3. Signed-in check (OWNER)<br/>12 / 12 old URLs → 404<br/>7 / 7 guest pages · research and search CLEAN"]
  C4 --> C2
  C2 -->|"all PASS"| ACC["ACCEPT O1 STAGING"]
  C2 -.->|"any content, 5xx"| HOLD["HOLD · INVITE-05 blocked<br/>no auto-rollback"]
```

## 9. Recommendation

**🟢 ACCEPT O1 STAGING.** The OWNER-run signed-in check in section 5 passed:
- C2: all 12 old internal URLs return 404;
- C3: the 7 guest pages load, and research and search hold no internal entry.

Gateway `c0e99033…` stays live. No rollback is needed, and none was done.

**Still on HOLD:**
- INVITE-05 (#6), which also needs S5 from #5 and a separate `GO INVITE-05`;
- merging PR #8 / PR #1;
- production and P3.
