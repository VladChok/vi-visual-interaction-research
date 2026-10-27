# VI Atlas · P2.5-R1 Safe Key Rotation · Result

**Scope:** STAGING ONLY · rotation done by the OWNER · verification read-only
**Verification run:** 2026-10-27, 03:06–03:08 UTC
**Source:** `2dcfd4fe7f36d19438a0145f9c3a11e2db43fdca` (branch `feature/private-access-p2-5-manager-csp`, clean)
**Result:** 🟢 **PASS**. The exposed key v2 is revoked, v3 is claimed by the OWNER's browser, and access is enforced.
**Recommendation to FRIDAY:** 🟢 **ACCEPT P2.5** (staging), on the conditions in section 6.

No raw key, cookie, session or device token, owner token, Authorization header, account ID or e-mail appears here. User and key IDs are shortened identifiers, not credentials. Claude neither read nor stored the v3 key: the OWNER clicked Replace key, saved v3 and logged in.

## Status legend

| Mark | Meaning |
|---|---|
| 🟢 PASS | verified live |
| 🟡 PENDING | waits for an OWNER decision |
| 🟠 CHANGE | proposed change; not made |
| 🔵 CHECK | verified by code and tests, not live |
| 🔴 FAIL / STOP | invariant broken |
| ⚪ NOT STARTED | out of scope |

## 1. Control states, before and after

Source: Admin Worker `GET /admin/users` through Cloudflare Access (sanitized output), read at 02:27:50 (before) and 03:06:47 / 03:07:41 (after).

| Field | Before (02:27:50) | After (03:06:47) | Status |
|---|---|---|---|
| User `oiD3…` | active | active | 🟢 |
| `keyVersion` | 2 | **3** | 🟢 |
| Key v1 `14G-…` | revoked | revoked | 🟢 |
| Key v2 `wpHz…` (exposed) | claimed, 00:43:55.546 | **revoked** | 🟢 |
| Key v3 `gGeQ…` | — | **claimed**; created 03:00:29.004, claimed 03:00:51.099 | 🟢 |
| Device `boundAt` | 00:43:55.546 | **03:00:51.099** | 🟢 |
| `lastLoginAt` | 00:43:55.546 | **03:00:51.099** | 🟢 |
| Session | none (idle expiry at 01:37:12, accepted by the OWNER) | **1 active**, created 03:00:51.099, absolute expiry 15:00:51.099, same device | 🟢 |
| User `2w8h…` | disabled, key revoked, no device or session | unchanged (`updatedAt` 2026-10-26 20:19:30) | 🟢 |
| Users in total | 2 | 2 | 🟢 |
| Gateway `vi-atlas-access-v2-staging` | `6e0b2a62` 100% | `6e0b2a62` 100% | 🟢 |
| Admin `vi-atlas-access-admin-staging` | `a51b5c13` 100% | `a51b5c13` 100% | 🟢 |
| Cloudflare account | the single expected staging account | same | 🟢 |

## 2. Checks

| # | Check | Result | Time (UTC) | Evidence | Status |
|---|---|---|---|---|---|
| R1 | Exactly one replace-key | v3 is the only new key, `keyVersion` went 2 → 3; a second replace would have produced v4 | 03:06:47 | Admin key list | 🟢 PASS |
| R2 | v2 revoked together with v3 creation | v2 `revoked`; the code revokes every live key in the same transaction that writes v3 (`AccessUser.replaceKey`, CAS on `expectedKeyVersion: 2`) | 03:00:29 | Admin + code | 🟢 PASS |
| R3 | Previous session ended | no session remained from v2: it expired by idle timeout at 01:37:12, before the rotation | 02:27:50 | Admin | 🟢 PASS |
| R4 | No `reset-device` used | device rebound only at the v3 claim (`boundAt` = `claimedAt`) | 03:00:51 | Admin | 🟢 PASS |
| R5 | Claim window | 22 s between v3 creation and claim | 03:00:29 → 03:00:51 | Admin | 🟢 PASS |
| R6 | Claim belongs to the OWNER | `claimedAt` = `boundAt` = `lastLoginAt` = session `createdAt` = 03:00:51.099, matching the OWNER's reported login | 03:06:47 | Admin + OWNER confirmation | 🟢 PASS |
| R7 | Exactly one valid session | 1 active, the same session at 03:06:47 and 03:07:41 (verification created none) | 03:07:41 | Admin | 🟢 PASS |
| R8 | Authorized Chrome reaches private Atlas | 200 for `/`, `/modules/shapes` (VI Shapes), `/research`, `/read/docs/09-shape-grammar`, `/raw/docs/09-shape-grammar.md`, `/raw/cases/doom.md`, `/app.js`, `/search-index.json`, `/assets/manifest.json`, `/assets/layouts/doom.svg`; all `private, no-store`, `Vary: Cookie`; 0 third-party requests | 03:07:16 | temporary tab in the OWNER's Chrome profile, closed afterwards | 🟢 PASS |
| R9 | Anonymous client denied | the same 10 paths: HTML → 302 `/login`, other → 401 `{"error":"unauthorized"}` (24 B); no content, no `cf-cache-status` | 03:07:25 | curl without cookies | 🟢 PASS |
| R10 | Forged session cookie denied | 401 | 03:07:30 | curl | 🟢 PASS |
| R11 | Login page public | `/login` 200 | 03:07:30 | curl | 🟢 PASS |
| R12 | No Gateway, Admin or production change | versions unchanged; no deploy or merge; production config never deployed (`workers_dev: false`, no routes) | 03:06:47 | `wrangler deployments list --env staging`, Git | 🟢 PASS |
| R13 | Exposed v2 cannot be used | v2 is `revoked`, and a revoked key is rejected at login | — | `tests/access-v2-do.test.mjs` ("a revoked key cannot log in again"); not tried live, since that needs the raw v2 key | 🔵 CHECK |

## 3. Confirmations (no secrets)

- The OWNER pressed **Replace key** once in the local Access Manager, in the row identified by status (active / claimed / claimed), and did not use Reset device.
- The OWNER saved v3 privately and logged in once in the regular Chrome profile.
- Claude did not read the key box, the login field, request bodies, cookies or tokens, and took no screenshots or DOM dumps.

## 4. Remaining limitations

| # | Item | Status |
|---|---|---|
| L-1 | v3 has no TTL (`expiresAt = null`, inherited). Revoke it, or disable the test user, when staging tests end. | 🟠 CHANGE (TTL support in Admin/Manager) |
| L-2 | Atlas pages ship only `frame-ancestors 'none'` as CSP; a custom production domain needs explicit HSTS. | 🟠 CHANGE |
| L-3 | Manager: no double-click guard (S2-2), no `createdAt` in `/api/state` (S2-4), duplicate labels without userId. | 🟠 CHANGE |
| L-4 | v3 must stay out of chats, tickets and repositories. If it is ever exposed, repeat this rotation; never use `reset-device` as a rotation. | 🟢 procedure documented |
| L-5 | Production | ⚪ NOT STARTED (HOLD) |

## 5. Diagrams

### 5.1 Rotation decision flow

```mermaid
flowchart TD
  P["Precheck read-only<br/>account, versions, keyVersion 2,<br/>v2 claimed, other users"] --> D{"Matches the final report?"}
  D -->|"no"| S1["STOP, report to OWNER"]
  D -->|"session idle-expired only"| G{"OWNER GO P2.5-R1?"}
  D -->|"yes"| G
  G -->|"no"| H["HOLD, no rotation"]
  G -->|"yes"| R["OWNER clicks Replace key once<br/>expectedKeyVersion 2<br/>never Reset device"]
  R --> C{"Replace succeeded?"}
  C -->|"version_conflict or error"| S2["STOP, diagnose, no retry"]
  C -->|"ok"| T["One transaction:<br/>v2 revoked, session revoked,<br/>v3 unused, keyVersion 3"]
  T --> K["OWNER saves v3 privately<br/>and logs in once in regular Chrome"]
  K --> L{"Login succeeded?"}
  L -->|"no"| S3["STOP, diagnose, no second rotation"]
  L -->|"yes"| V{"claimedAt = boundAt = lastLoginAt<br/>= OWNER login time,<br/>exactly one session?"}
  V -->|"no"| X["Unexpected claim:<br/>OWNER revokes v3 at once, STOP"]
  V -->|"yes"| A["Access checks:<br/>authorized 200, anonymous 302 or 401"]
  A --> OK["PASS, recommend ACCEPT"]
```

### 5.2 Security pipeline

```mermaid
flowchart LR
  subgraph OWNERSIDE["OWNER machine"]
    MGR["Access Manager v0.2<br/>127.0.0.1:4176, nonce CSP"]
    CHR["Regular Chrome<br/>bound device cookie"]
    VAULT["Private key storage<br/>never chat or Git"]
  end
  subgraph CF["Cloudflare staging"]
    CA["Cloudflare Access<br/>service-token policy"]
    AD["Admin Worker<br/>a51b5c13"]
    GW["Gateway Worker<br/>6e0b2a62, run_worker_first"]
    DO["AccessUser Durable Object<br/>keys, device, session"]
    AS["Static Assets<br/>Atlas, Shapes, Markdown"]
  end
  subgraph CLAUDESIDE["Claude, read-only"]
    RO["Sanitized Admin reads<br/>status and timestamps only"]
    NEG["Anonymous probes<br/>302 or 401 expected"]
  end
  MGR -->|"replace-key, CAS keyVersion"| CA --> AD --> DO
  AD -->|"raw v3 shown once"| MGR --> VAULT
  VAULT -->|"one login"| CHR
  CHR -->|"POST /auth/login"| GW --> DO
  GW -->|"valid session only"| AS
  RO --> CA
  NEG --> GW
  PROD["Production<br/>HOLD"]
```

## 6. Recommendation for closing P2.5

🟢 **ACCEPT P2.5 (staging)**, on these conditions:

1. FRIDAY independently reviews this report and the Admin state, and the OWNER decides.
2. L-1: revoke the v3 test key, or disable the test user, when staging use ends, or before any production work.
3. L-2 and L-3 go into the production-readiness stage. They do not block P2.5.
4. Production stays on HOLD. No merge or deploy follows from this report.
