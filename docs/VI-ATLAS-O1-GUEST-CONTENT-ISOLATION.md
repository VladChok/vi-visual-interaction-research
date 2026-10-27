# VI Atlas · O1-P01 Guest Content Isolation · Release Notes

**Scope:** CODE + TESTS + DRAFT PR ONLY · no deploy, no merge, no users or keys, OWNER v3 untouched
**Sources:** GitHub Issue #7 (O-1 finding and FRIDAY implementation GO) · blocks INVITE-05 (Issue #6)
**Base:** `7784f261cb97a3bfd15930b31cbbc89d1c1f3e3f` (P2.6 staging report) on `feature/private-access-p2-6-hardening`
**Branch:** `feature/vi-atlas-guest-content-isolation` · Draft PR stacked on `feature/private-access-p2-6-hardening` (not `main`)
**Date:** 2026-10-27
**Revision:** O1-R1, on `b9232b0`. It adds a fail-closed OWNER review gate and guarantees that no stale or partial `.site-dist` survives a failed build (section 3.1). This answers FRIDAY's CHANGES REQUESTED on PR #8.
**Result:** 🔵 **READY FOR FRIDAY REVIEW.** The OWNER confirmed the content classification on 2026-10-27 (section 8).
- `npm test`: 269 of 269 pass. That is 257 existing tests, 11 build tests and 1 gateway runtime test.
- 14 of 14 mutations were killed: 7 for R1 and 7 earlier ones re-run.
- `npm run staging:dry-run`: PASS for gateway and admin, nothing uploaded.

**Live state:** staging is unchanged. Gateway `8d4b2b43` still serves the old build, including the internal reports, until a separate OWNER GO for a gateway deploy.

No raw key, cookie, token, credential, account ID, e-mail, Workers subdomain or full private ID appears here.

## 1. Summary

| # | Item | Change | Status |
|---|---|---|---|
| 1 | Content policy | `site/guest-content-manifest.json` sets the policy to deny by default. The build publishes only files listed with `audience: "guest"`. Every other file, including any new `docs/*.md`, stays in the private repository. Every entry is an explicit path with a class and a reason; no globs or prefixes. | 🔵 |
| 2 | Build | `scripts/build-site.mjs` applies the policy before anything is written. This covers `raw/` files, `read/` pages, the `research.html` list, `search-index.json` records, links inside Markdown, the sidebar, the home page, and assets. The policy is enforced by `scripts/guest-content.mjs`. | 🔵 |
| 3 | Fail-closed guards | The build stops in these cases:<br/>• a manifest entry names a missing file, has an unknown audience or a glob;<br/>• the policy is not deny-by-default;<br/>• an essential page (LICENSE, coverage, Research 09, Beauty) is excluded;<br/>• **R1:** an entry is pending OWNER review (`review: "owner"`) but marked guest, a `review` value is unknown, or `owner-confirmed` is used without a valid `ownerConfirmed` date.<br/><br/>An **output tripwire** scans every generated file for infrastructure words such as `wrangler`, `cloudflare`, `workers.dev`, `VI-ATLAS-P2` and `private-access`; one hit fails the build.<br/><br/>**R1:** any failed build, at any step, leaves **no** `.site-dist`, neither the previous one nor a partial one. Unclassified inputs are excluded and named in a warning. | 🔵 |
| 4 | Tests | 11 build tests in `tests/guest-content.test.mjs`. They cover negative, positive, inventory, fail-closed, idempotence and stale-file cases, and run on the real output plus throwaway copies of the repository. 1 gateway test in the local Workers runtime: old internal URLs return 404 with a session and 302/401 without one. | 🔵 |
| 5 | Staging check after deploy | A plan only (section 7). It needs a separate OWNER GO for a gateway deploy. | 🟡 |

## 2. Content policy and file-by-file classification

Rows marked **OWNER ✔** were borderline decisions. They followed FRIDAY's guidance or the conservative choice, and the OWNER confirmed them on 2026-10-27 (section 8).

### 2.1 Markdown documents

| File | Audience | Class | Review | Why |
|---|---|---|---|---|
| `docs/VI-ATLAS-P2.5-FINAL-VALIDATION.md` | private | access-security-report | — | deployments, versions, key and session state |
| `docs/VI-ATLAS-P2.5-R1-ROTATION-RESULT.md` | private | access-security-report | — | live key rotation record |
| `docs/VI-ATLAS-P2.6-ACCESS-HARDENING.md` | private | access-security-report | — | gateway, Admin, Manager security design |
| `docs/VI-ATLAS-P2.6-STAGING-VALIDATION.md` | private | access-security-report | — | staging deploy evidence |
| `docs/VI-ATLAS-O1-GUEST-CONTENT-ISOLATION.md` (this file) | private | access-security-report | — | content policy audit |
| `docs/private-access.md`, `docs/private-access-v2.md` | private | access-security-design | — | access architecture and operations |
| `docs/atlas-prototype-report.md` | private | development-report | — | branch, local server, implementation notes |
| `README.md` | private | repository-overview | OWNER ✔ | repository front page with local run instructions |
| `CONTRIBUTING.md` | private | contributor-guide | OWNER ✔ | contributor instructions |
| `site/README.md` | private | developer-guide | OWNER ✔ | how to run, build and extend the site |
| `site/design-reference.md` | private | design-process | OWNER ✔ | internal visual reference lock and tool notes |
| `assets/screenshots/README.md` | private | contributor-guide | OWNER ✔ | rules for adding screenshots |
| `docs/09-shape-grammar.md` | guest | research | OWNER ✔ | VI Research 09 |
| `docs/beauty-research.md` | guest | research | OWNER ✔ | Beauty colour research |
| `docs/coverage.md` | guest | research | OWNER ✔ | coverage and gaps; linked from every page |
| `docs/data-dictionary.md` | guest | research | OWNER ✔ | meaning of data fields; no operational content |
| `docs/gacha-contexts.md`, `docs/history.md`, `docs/methodology.md`, `docs/theory.md` | guest | research | OWNER ✔ | research texts |
| `docs/provenance.md` | guest, **raw withheld** | research | OWNER ✔ | The page is readable. The owner-only ChatGPT conversation link is shown as plain text. The raw Markdown, which contains that reference, is not published. |
| `catalog/colors.md`, `catalog/layouts.md`, `catalog/symbols.md` | guest | catalog | — | research catalogs |
| `cases/*.md` (15 files, each listed) | guest | case-study | — | game cases |
| `sources/README.md`, `sources/media.md` | guest | source-registry | — | bibliography and media register |
| `LICENSE.md` | guest | license | — | licences and attribution; footer of every page |

### 2.2 Data, schemas and assets

| Input | Audience | Review | Note |
|---|---|---|---|
| `data/*.json`, `data/*.csv` (10 files, each listed) | guest | — | research data; `vi-semantics.json` is linked from guest pages |
| `sources/manifest.json`, `sources/atlas-history.json`, `sources/media.json` | guest | — | source registries |
| `LICENSE-CODE.txt` | guest | — | MIT licence named in `LICENSE.md` |
| `schemas/*.schema.json` (3) | private | OWNER ✔ | developer schemas; not linked from any guest page |
| `assets/manifest.json` | private | OWNER ✔ | asset registry with hashes. It decides which SVGs are published but is not published itself. |
| SVGs listed in `assets/manifest.json` (71: 55 symbols, 15 layouts, 1 atlas) | guest | — | original analytic SVGs, hash-checked by `scripts/validate.mjs`. Before, the whole `assets/` folder was copied. |

### 2.3 Inputs reviewed but not governed by the manifest

| Input | How it reaches the Atlas | Finding |
|---|---|---|
| `site/content/*.md` (6) | rendered into the six module pages, never published as files | research text only. Links inside it now pass through the same filter. |
| `site/modules.json`, `site/timeline.json` | rendered into pages | research text only |
| `site/app.js`, `site/style.css`, `site/favicon.svg` | copied as the frontend | unchanged |
| `site/lib.mjs`, `scripts/`, `worker/`, `manager/`, `tests/`, wrangler configs, `package*.json` | never part of `.site-dist` | unchanged; the gateway runtime test confirms they are 404 |

The output tripwire covers everything in the first three rows as well. A build in which any of these files carries an infrastructure word is blocked.

## 3. Build changes (`scripts/build-site.mjs`, `site/lib.mjs`, `scripts/guest-content.mjs`)

- **Order.** `loadGuestPolicy()` runs before `.site-dist` is written. `raw/`, `read/`, assets, search records and the research list are all generated from the guest sets only. The old `walk('docs')` and `cpSync('assets')` are gone.
- **Links.** `markdown(text, file, isPublished)` passes a predicate through to `resolveLink`.
  - A link to an unpublished repository path is rendered as its label, without a link.
  - Under the predicate, an owner-only `chatgpt-conversation:` link becomes plain text too.
  - Without a predicate (unit tests, other callers) behaviour is unchanged.
- **Hard-wired links.**
  - The sidebar and footer links to coverage and LICENSE, and the Research 09 and Beauty links, go through `essential()`. If one of those pages is ever excluded, the build fails.
  - The three contributor links to `site/README.md` go through `optional()`. They are omitted while that guide is private: the sidebar "＋ Как дополнить атлас", the home "Как добавить материал" and research "Добавить запись". The same applies to the per-case "Полная запись Markdown" link.
- **Search.** Document records index the Markdown text with local and private link targets removed; labels stay. Claims extraction is unchanged.
- **Raw Markdown.** Raw Markdown is published only when the entry allows it (`raw: false` for provenance). The read page then omits its "Исходный Markdown" link.
- **Stale files.** `.site-dist` is still removed and recreated on every build. A test plants stale internal files and checks that a rebuild removes them and is byte-identical.

### 3.1 O1-R1: OWNER review gate and failed-build cleanup

**Review gate (`scripts/guest-content.mjs`).** `loadGuestPolicy()` runs before anything is written and enforces these rules:

| Entry | Result |
|---|---|
| no `review` | normal decision |
| `review: "owner"` + `audience: "private"` | allowed: a pending decision stays private |
| `review: "owner"` + `audience: "guest"` | **build fails**: a pending decision is never published, and never silently turned into a guest entry |
| `review: "owner-confirmed"` | allowed only if the manifest's `ownerConfirmed` is a real `YYYY-MM-DD` date that survives a round-trip, so `2026-02-30` is rejected |
| any other `review` value, including `""` | **build fails** |

**Decision flow for a borderline file:**
1. It is added with `review: "owner"` and `audience: "private"`.
2. The OWNER decides.
3. The entry becomes `review: "owner-confirmed"` with the chosen audience, and `ownerConfirmed` is set to the decision date.

The 18 entries confirmed on 2026-10-27 are unchanged, and a test pins them: 9 guest and 9 private.

**Cleanup (`scripts/build-site.mjs`).**
- **Path checks first.** The output path checks now run before anything else.
- **Old output removed.** The previous `.site-dist` is deleted before any input or manifest is read.
- **Partial output removed.** An exit hook deletes `.site-dist` whenever the process ends without reaching the final `complete=true`, or with a non-zero code. This covers a manifest error, an unreadable input, an essential-page error after pages were written, and the tripwire.
- **Deploys.** `scripts/deploy-staging.mjs` runs this build, and its failure stops the deploy. A failed build can therefore never be followed by a deploy of an older or half-written Atlas.

## 4. Before / after generated-site inventory

| Measure | Before (`7784f26`) | After | Δ |
|---|---|---|---|
| Files in `.site-dist` | 205 | 175 | −30 removed, 0 added |
| Documents (`read/` pages) | 42 | 30 | −12 |
| Search records | 214 | 202 | −12 (all "Документы" records of excluded files) |

**Removed files (30):**
- **Read pages (12):** every internal and private document from section 2.1:
  - the four P2.5/P2.6 reports;
  - `private-access`, `private-access-v2`;
  - `atlas-prototype-report`;
  - `README`, `CONTRIBUTING`, `site/README`, `site/design-reference`;
  - `assets/screenshots/README`.
- **Raw Markdown (13):** the same 12 files, plus `raw/docs/provenance.md`.
- **Raw schemas (3).**
- **Other (2):** `assets/manifest.json`, `assets/screenshots/README.md`.

**Changes to surviving files:** these were checked byte by byte against a build of `7784f26`.

| Change | Files |
|---|---|
| The sidebar contributor link "＋ Как дополнить атлас" is gone | every HTML page |
| The home page has no "Как добавить материал" link; the text stays | `index.html` |
| The research page has no "Добавить запись" link, and the 12 excluded documents are no longer listed | `research.html` |
| "На главную" (to `README.md`) is plain text | `read/docs/09-shape-grammar.html` |
| The conversation link label is plain text | `read/docs/provenance.html` |
| Search text has no local or private link targets; 12 records were removed | `search-index.json` |

There are no other differences. Design, CSS, JS and the frontend are unchanged.

## 5. Verification (local only)

| Check | Result |
|---|---|
| `npm test` (validator plus 16 suites) | **269 / 269** |
| Build tests, the 10 from P01:<br/>• manifest, negative, inventory, provenance, links and positive;<br/>• new-doc, tripwire and manifest/essential fail-closed;<br/>• idempotence and stale files. | 11 / 11 |
| Build tests added or changed in R1:<br/>• **Pending OWNER review:** a newly listed `docs/borderline-candidate.md` with guest + `review: "owner"` fails the build and leaves no output. As private + `review: "owner"` it builds, and its marker appears nowhere. As guest + `owner-confirmed` it is published to read, raw, research and search, and the rest of the corpus is intact.<br/>• **Prior output:** each failure case starts from a sandbox that already holds a good build. There are 11 manifest and review cases, one unreadable input and the tripwire, and every one leaves no `.site-dist`.<br/>• **Pinned decisions:** the 18 OWNER-confirmed entries are pinned. | included above |
| New gateway runtime test: 12 formerly published internal URLs return 404 with a session, as HTML and as `*/*`, with tiny bodies and `private, no-store`; without a session 302/401; guest raw Markdown is still served | 1 / 1 |
| Mutation check, R1: pending-guest gate, unknown review, `ownerConfirmed` check, date round-trip, exit cleanup, initial clean, success flag | **7 / 7 killed** |
| Mutation check, P01 re-run: link filter, raw withholding, tripwire throw, unclassified warning, essential check, private raw, missing-file check | **7 / 7 killed** (the eighth P01 mutation targeted the tripwire's own delete, which R1 replaced with the exit cleanup) |
| `npm run staging:dry-run` | gateway and admin PASS; bundles built; nothing uploaded |
| Secret and internal-text scan of the diff and of `.site-dist` | clean; output tripwire 0 hits |

A future `docs/operator-test-secret.md` or `docs/secret-operator-example.md` is built without any manifest change. It is excluded from every output file: its unique marker appears nowhere, and the build warns that it is unclassified.

## 6. Security boundary

### 6.1 OWNER-private GitHub vs guest-visible Atlas

```mermaid
flowchart LR
  subgraph GH["Private GitHub repository (OWNER and developers only)"]
    INT["Internal: VI-ATLAS-P2.x / O1 reports<br/>private-access*, prototype report"]
    DEV["Developer / contributor: README, CONTRIBUTING<br/>site/README, design-reference, screenshots README<br/>schemas, assets/manifest.json"]
    RES["Research: docs (9), catalog (3), cases (15)<br/>sources, LICENSE, data, SVG registry entries"]
    NEW["Any new file<br/>(unclassified)"]
    MAN[["site/guest-content-manifest.json<br/>deny by default · explicit paths · reasons"]]
  end
  MAN -->|"audience: guest"| B["build-site.mjs<br/>raw / read / search / research / links / assets"]
  RES --> MAN
  INT -.->|"private: never copied"| X1(("✗"))
  DEV -.->|"private: never copied"| X1
  NEW -.->|"not listed: excluded + warning"| X1
  B --> TW{"Output tripwire<br/>infrastructure words?"}
  TW -->|"hit"| STOP["Delete .site-dist<br/>build fails"]
  TW -->|"clean"| D[".site-dist (175 files)"]
  subgraph CF["Guest-visible Atlas (any signed-in user: OWNER or beta-0x)"]
    GW["Gateway: session required for every path"] --> AS["Static Assets = .site-dist only<br/>anything else → 404"]
  end
  D -->|"separate OWNER GO: gateway deploy"| GW
```

### 6.2 Where a file can go

```mermaid
flowchart TD
  F["Repository file"] --> Q1{"Listed in manifest?"}
  Q1 -->|"no"| EX["Excluded everywhere<br/>named in build warning"]
  Q1 -->|"private"| EX2["Excluded everywhere"]
  Q1 -->|"guest"| RV{"review: owner (pending)?<br/>unknown review? owner-confirmed<br/>without ownerConfirmed date?"}
  RV -->|"yes"| FAIL["Build fails<br/>no .site-dist left (old or partial)"]
  RV -->|"no"| Q2{"Kind"}
  Q2 -->|"Markdown"| P["read/ page + research list + search record"]
  P --> Q3{"raw: false?"}
  Q3 -->|"no"| R["also raw/ Markdown"]
  Q3 -->|"yes"| NR["no raw file, no 'Исходный Markdown' link"]
  Q2 -->|"JSON / CSV / TXT"| RD["raw/ file"]
  Q2 -->|"SVG in asset registry"| A["assets/ file"]
  P --> L{"Links inside the page"}
  L -->|"to a guest path or https"| OK["link kept"]
  L -->|"to an excluded path or chatgpt-conversation:"| T["label as plain text"]
```

## 7. Stale assets: staging-only validation plan (needs a separate OWNER GO)

**Why a deploy is needed:** the deployed staging gateway `8d4b2b43` still serves the old build, with all 12 internal documents, to any signed-in user.

**Expected effect of a deploy:** Workers Static Assets ties an asset manifest to each Worker version, so a new gateway version built from this branch should answer the removed paths with 404. The local runtime test shows exactly this. On Cloudflare it must still be **verified live**, not assumed.

**Plan, after an explicit OWNER GO for one gateway deploy** (Admin unchanged, no user or key changes):

1. **Precheck (read-only):** SHA, clean tree, versions, 2 users, `rollback-check --expect-users=2` SAFE.
2. **Deploy:** `scripts/deploy-staging.mjs gateway --deploy --confirm=…`. The guard rebuilds `.site-dist`, so the policy and the tripwire run again. Record the old and new version IDs.
3. **Anonymous checks:** the 12 old internal `read/` and `raw/` URLs and representative guest paths. HTML gets 302 `/login`, everything else 401, all with security headers and `private, no-store`. Record status and headers only.
4. **Authorized checks, by the OWNER, on the bound device:**
   - open each old internal URL; expect a 404 page and no document text;
   - in DevTools Network, record the status column only;
   - search the Atlas for `P2.6`, `staging`, `Cloudflare` and `ключ`; expect 0 internal results;
   - check that `research.html` lists no `VI-ATLAS` entry.

   Claude does not read cookies, page bodies of internal URLs, or keys.
5. **Post-check:** state unchanged except the OWNER's login; rollback-check SAFE.

**If any old internal URL still returns content after the deploy:** STOP for FRIDAY review. Two scoped options would then be weighed:
- **(A)** a gateway path deny-list for the excluded paths, generated from the manifest;
- **(B)** asking Cloudflare to purge the old asset version.

Gateway code is **not** changed in this PR.

## 8. OWNER decisions and remaining gates

**OWNER confirmation (2026-10-27).** The OWNER confirmed decisions 1–3 in the session. The manifest records this as `ownerConfirmed` plus `review: "owner-confirmed"` on the 18 affected entries.

1. ✔ **Guest-visible:** the 9 research documents 09-shape-grammar, beauty-research, coverage, data-dictionary, gacha-contexts, history, methodology, provenance (page only) and theory.
2. ✔ **Kept private:**
   - `README.md`, `CONTRIBUTING.md`, `site/README.md`, `site/design-reference.md`, `assets/screenshots/README.md`;
   - `schemas/*` and `assets/manifest.json`.
3. ✔ **Visible effect accepted:** the sidebar "＋ Как дополнить атлас" and two other contributor links are removed.
4. **Per-user authorisation:** the Atlas still has no per-document authorisation. OWNER and guests see the same build, so the OWNER reads internal reports on GitHub, not in the Atlas. This is by design and noted here.
5. **Release gates (unchanged):**
   - INVITE-05 stays on HOLD until three things are done: this code review, a gateway deploy with section 7 PASS, and the S3/S5 disposition from Issue #5.
   - Production, merge and P3 also stay on HOLD.

## 9. Limitations

- The tripwire is a word list. It catches the known infrastructure vocabulary, not every possible sensitive sentence. The primary control is the reviewed allowlist.
- `site/content`, `site/modules.json` and `site/timeline.json` are always rendered, as they were before. They are reviewed source and are covered by the tripwire, but they are not in the manifest.
- The live 404 behaviour of removed assets on Cloudflare is expected but not yet verified (section 7).
