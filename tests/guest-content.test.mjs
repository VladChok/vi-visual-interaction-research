// O1-P01: guest content isolation. The Atlas build publishes only what
// site/guest-content-manifest.json names; internal access, security,
// development and contributor documents never reach .site-dist in any form
// (raw, read page, research list, search index, links), and a new document
// stays out until it is added on purpose.
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadGuestPolicy, candidateInputs, unclassified, auditOutput, OUTPUT_TRIPWIRE } from '../scripts/guest-content.mjs';
import { docUrl, resolveLink, markdown } from '../site/lib.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(root, '.site-dist');
execFileSync(process.execPath, ['scripts/build-site.mjs'], { cwd: root, stdio: 'pipe' });

const policy = loadGuestPolicy(root);
const { documents, raw: rawEntries } = policy.manifest;
const privateDocs = Object.keys(documents).filter(f => documents[f].audience === 'private');
const privateRaw = Object.keys(rawEntries).filter(f => rawEntries[f].audience === 'private');
const walk = dir => fs.readdirSync(dir, { withFileTypes: true }).flatMap(f => f.isDirectory() ? walk(path.join(dir, f.name)) : [path.join(dir, f.name)]);
const outputFiles = dir => walk(dir).map(f => path.relative(dir, f).replaceAll('\\', '/')).sort();
const readOut = p => fs.readFileSync(path.join(dist, p), 'utf8');
const titleOf = file => fs.readFileSync(path.join(root, file), 'utf8').match(/^# (.+)/m)?.[1];

// The internal documents FRIDAY named in Issue #7, by name, so the test does
// not depend on the manifest to know what must stay out.
const KNOWN_INTERNAL = [
  'docs/VI-ATLAS-P2.5-FINAL-VALIDATION.md', 'docs/VI-ATLAS-P2.5-R1-ROTATION-RESULT.md',
  'docs/VI-ATLAS-P2.6-ACCESS-HARDENING.md', 'docs/VI-ATLAS-P2.6-STAGING-VALIDATION.md',
  'docs/private-access.md', 'docs/private-access-v2.md', 'docs/atlas-prototype-report.md',
  'docs/VI-ATLAS-O1-GUEST-CONTENT-ISOLATION.md',
];

// A throwaway copy of exactly what the build reads, so fail-closed cases can
// add or change files without touching the checkout.
const temps = [];
after(() => { for (const dir of temps) fs.rmSync(dir, { recursive: true, force: true }); });
function sandbox() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vi-o1-'));
  temps.push(dir);
  for (const p of ['scripts', 'site', 'data', 'sources', 'schemas', 'assets', 'docs', 'catalog', 'cases', 'README.md', 'LICENSE.md', 'CONTRIBUTING.md', 'LICENSE-CODE.txt', 'package.json']) {
    fs.cpSync(path.join(root, p), path.join(dir, p), { recursive: true });
  }
  return dir;
}
const build = dir => spawnSync(process.execPath, ['scripts/build-site.mjs'], { cwd: dir, encoding: 'utf8' });

test('manifest: deny by default, every current input has a decision, internal classes are never guest', () => {
  assert.equal(policy.manifest.policy, 'deny-by-default');
  assert.deepEqual(unclassified(root, policy), [], 'every Markdown/JSON/CSV input needs an explicit guest or private decision');
  for (const file of KNOWN_INTERNAL) assert.equal(documents[file]?.audience, 'private', file);
  for (const file of candidateInputs(root)) {
    if (/^docs\/(VI-ATLAS-|private-access)/.test(file)) assert.equal(policy.classify(file).audience, 'private', file);
  }
  for (const [file, entry] of Object.entries({ ...documents, ...rawEntries })) {
    if (/security|development|developer|contributor|design-process|repository/.test(entry.class)) assert.equal(entry.audience, 'private', `${file} (${entry.class})`);
  }
  // The OWNER's 2026-10-27 decisions stay exactly as confirmed (18 entries).
  assert.equal(policy.manifest.ownerConfirmed, '2026-10-27');
  const confirmed = audience => Object.entries({ ...documents, ...rawEntries }).filter(([, e]) => e.review === 'owner-confirmed' && e.audience === audience).map(([f]) => f).sort();
  assert.deepEqual(confirmed('guest'), ['docs/09-shape-grammar.md', 'docs/beauty-research.md', 'docs/coverage.md', 'docs/data-dictionary.md', 'docs/gacha-contexts.md', 'docs/history.md', 'docs/methodology.md', 'docs/provenance.md', 'docs/theory.md']);
  assert.deepEqual(confirmed('private'), ['CONTRIBUTING.md', 'README.md', 'assets/manifest.json', 'assets/screenshots/README.md', 'schemas/cases.schema.json', 'schemas/observations.schema.json', 'schemas/symbols.schema.json', 'site/README.md', 'site/design-reference.md']);
  assert.ok(!Object.values({ ...documents, ...rawEntries }).some(e => e.review === 'owner'), 'no decision is left pending');
  // Explicit paths only: no globs, folders or prefixes stand in for a decision.
  for (const file of [...Object.keys(documents), ...Object.keys(rawEntries)]) assert.doesNotMatch(file, /[*?[\]{}]|\/$/, file);
});

test('negative: no excluded document reaches raw/, read/, research.html, search or any link', () => {
  const files = outputFiles(dist);
  const html = files.filter(f => f.endsWith('.html')).map(f => readOut(f)).join('\n');
  const research = readOut('research.html');
  const indexText = readOut('search-index.json');
  const index = JSON.parse(indexText);
  for (const file of [...privateDocs, ...KNOWN_INTERNAL]) {
    const page = docUrl(file).slice(1), rawPath = 'raw/' + file, title = titleOf(file);
    assert.ok(!files.includes(page), `${page} must not be built`);
    assert.ok(!files.includes(rawPath), `${rawPath} must not be copied`);
    assert.ok(!html.includes(`href="/${page}`) && !html.includes(`href="/${rawPath}`), `no link to ${file}`);
    assert.ok(!research.includes('>' + file + '<'), `research.html must not list ${file}`);
    assert.ok(!index.some(r => r.url.startsWith('/' + page) || r.origin === file), `no search record for ${file}`);
    if (title) {
      assert.ok(!indexText.includes(title), `search must not hold the title of ${file}`);
      assert.ok(!research.includes('>' + title), `research.html must not show the title of ${file}`);
    }
  }
  for (const file of privateRaw) assert.ok(!files.includes('raw/' + file) && !files.includes(file), `${file} must not be published`);
  assert.ok(!files.some(f => f.startsWith('read/docs/VI-ATLAS') || f.startsWith('raw/docs/VI-ATLAS') || /private-access/.test(f)));
  assert.deepEqual(auditOutput(dist), [], 'no infrastructure words anywhere in the output');
});

test('inventory: the output is exactly the guest set (pages, raw files, SVGs) and nothing else', () => {
  const files = outputFiles(dist);
  const read = files.filter(f => f.startsWith('read/'));
  assert.deepEqual(read, policy.docs.map(f => docUrl(f).slice(1)).sort());
  const raw = files.filter(f => f.startsWith('raw/'));
  assert.deepEqual(raw, [...policy.raw, ...policy.docs.filter(policy.rawMarkdown)].map(f => 'raw/' + f).sort());
  const assets = files.filter(f => f.startsWith('assets/'));
  assert.deepEqual(assets, [...policy.assets].sort());
  const generated = ['404.html', 'app.js', 'favicon.svg', 'index.html', 'research.html', 'robots.txt', 'search-index.json', 'search.html', 'sources.html', 'style.css'];
  const rest = files.filter(f => !/^(read|raw|assets|modules|cases)\//.test(f));
  assert.deepEqual(rest, generated);
});

test('owner-only references: provenance is readable, but its private conversation link and raw Markdown are not published', () => {
  const page = readOut('read/docs/provenance.html');
  assert.match(page, /Разработка теории символов/, 'the link label stays as text');
  assert.ok(!fs.existsSync(path.join(dist, 'raw/docs/provenance.md')));
  assert.ok(!page.includes('/raw/docs/provenance.md'), 'no "source Markdown" link when raw is withheld');
  for (const f of outputFiles(dist)) assert.ok(!/chatgpt-conversation/i.test(readOut(f)), f);
});

test('links into excluded files become plain text; links between guest files still work', () => {
  const grammar = readOut('read/docs/09-shape-grammar.html');
  assert.ok(!grammar.includes('href="/read/README.html"'), 'README.md is private');
  assert.ok(grammar.includes('href="/read/docs/methodology.html"'), 'guest-to-guest link kept');
  const isPublished = f => f === 'docs/theory.md';
  assert.equal(resolveLink('theory.md', 'docs/a.md', isPublished), '/read/docs/theory.html');
  assert.equal(resolveLink('VI-ATLAS-P2.6-ACCESS-HARDENING.md', 'docs/a.md', isPublished), null);
  assert.equal(resolveLink('../schemas/cases.schema.json', 'docs/a.md', isPublished), null);
  assert.equal(resolveLink('chatgpt-conversation://abc', 'docs/a.md', isPublished), null);
  assert.equal(resolveLink('https://example.com/x', 'docs/a.md', isPublished), 'https://example.com/x');
  const html = markdown('[ops](private-access.md) and [theory](theory.md)', 'docs/a.md', isPublished).html;
  assert.equal(html, '<p>ops and <a href="/read/docs/theory.html">theory</a></p>');
  for (const page of ['index.html', 'research.html', 'modules/color.html']) {
    assert.ok(!readOut(page).includes('/read/site/README.html'), `${page}: no link to the developer guide`);
  }
});

test('positive: modules, game cases, research documents, sources and search remain available', () => {
  for (const id of JSON.parse(fs.readFileSync(path.join(root, 'site/modules.json'), 'utf8')).map(m => m.id)) assert.ok(fs.existsSync(path.join(dist, 'modules', id + '.html')), id);
  const cases = JSON.parse(fs.readFileSync(path.join(root, 'data/cases.json'), 'utf8')).cases;
  assert.equal(cases.length, 15);
  for (const c of cases) {
    assert.ok(fs.existsSync(path.join(dist, 'cases', c.id + '.html')), c.id);
    assert.ok(fs.existsSync(path.join(dist, 'read/cases', c.id + '.html')), c.id);
    assert.ok(fs.existsSync(path.join(dist, c.layout_asset)), c.layout_asset);
  }
  const research = readOut('research.html');
  for (const file of ['docs/09-shape-grammar.md', 'docs/beauty-research.md', 'docs/gacha-contexts.md', 'docs/history.md', 'docs/methodology.md', 'docs/provenance.md', 'docs/theory.md', 'docs/coverage.md', 'catalog/symbols.md', 'sources/README.md', 'LICENSE.md']) {
    assert.ok(fs.existsSync(path.join(dist, docUrl(file).slice(1))), file);
    assert.ok(research.includes(`href="${docUrl(file)}"`), `research.html lists ${file}`);
  }
  const index = JSON.parse(readOut('search-index.json'));
  assert.deepEqual(index.filter(r => r.kind === 'Документы').map(r => r.url).sort(), policy.docs.map(docUrl).sort());
  assert.ok(index.some(r => r.kind === 'Источники'));
  assert.ok(readOut('sources.html').includes('/read/docs/09-shape-grammar.html'));
  assert.ok(fs.existsSync(path.join(dist, 'raw/data/vi-semantics.json')));
});

test('fail closed: a new docs/*.md is excluded everywhere until the manifest names it', () => {
  const dir = sandbox();
  const marker = 'o1p01-operator-marker-' + crypto.randomBytes(6).toString('hex');
  fs.writeFileSync(path.join(dir, 'docs/operator-test-secret.md'), `# Operator test ${marker}\n\nInternal runbook ${marker}.\n`);
  fs.writeFileSync(path.join(dir, 'docs/secret-operator-example.md'), `# Secret operator example ${marker}\n\nStaging notes ${marker}.\n`);
  const result = build(dir);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /unclassified file\(s\) excluded: .*docs\/operator-test-secret\.md/);
  const out = path.join(dir, '.site-dist');
  for (const f of outputFiles(out)) {
    assert.ok(!f.includes('operator-test-secret') && !f.includes('secret-operator-example'), f);
    assert.ok(!fs.readFileSync(path.join(out, f), 'utf8').includes(marker), `${f} holds the new document`);
  }
});

// A sandbox that already holds a good, deployable build, so a failure case
// proves the old output is removed too, not only that no new one appears.
function sandboxWithOutput() {
  const dir = sandbox();
  const result = build(dir);
  assert.equal(result.status, 0, result.stderr);
  assert.ok(fs.existsSync(path.join(dir, '.site-dist', 'index.html')), 'prior output present');
  return dir;
}
const manifestPath = dir => path.join(dir, 'site/guest-content-manifest.json');
const editManifest = (dir, change) => {
  const manifest = JSON.parse(fs.readFileSync(manifestPath(dir), 'utf8'));
  change(manifest);
  fs.writeFileSync(manifestPath(dir), JSON.stringify(manifest));
};
function assertFailedWithoutOutput(dir, error, name) {
  const result = build(dir);
  assert.notEqual(result.status, 0, name);
  assert.match(result.stderr, error, name);
  assert.ok(!fs.existsSync(path.join(dir, '.site-dist')), `${name}: a failed build must leave no .site-dist (old or partial)`);
}

test('fail closed: infrastructure text in a guest file blocks the build and removes the previous output', () => {
  const dir = sandboxWithOutput();
  fs.appendFileSync(path.join(dir, 'docs/theory.md'), '\n\nDeploy with wrangler to workers.dev.\n');
  assertFailedWithoutOutput(dir, /Guest build blocked, internal content in output: .*read\/docs\/theory\.html/, 'tripwire');
  assert.ok(OUTPUT_TRIPWIRE.test('VI-ATLAS-P2.7') && !OUTPUT_TRIPWIRE.test('access-key ammo armor'), 'tripwire spares research words');
});

test('fail closed: a broken manifest, review gate or excluded essential page stops the build and removes the previous output', () => {
  const dir = sandboxWithOutput();
  const original = fs.readFileSync(manifestPath(dir), 'utf8');
  const cases = [
    ['missing file', m => { m.documents['docs/not-there.md'] = { audience: 'guest', reason: 'x' }; }, /does not exist/],
    ['unknown audience', m => { m.documents['docs/theory.md'].audience = 'public'; }, /audience guest or private/],
    ['glob', m => { m.documents['docs/*.md'] = { audience: 'guest', reason: 'x' }; }, /invalid path/],
    ['not deny-by-default', m => { m.policy = 'allow'; }, /deny-by-default/],
    ['unknown review value', m => { m.documents['docs/theory.md'].review = 'approved'; }, /unknown review "approved"/],
    ['empty review value', m => { m.documents['docs/theory.md'].review = ''; }, /unknown review ""/],
    ['guest entry pending OWNER review', m => { m.documents['docs/theory.md'].review = 'owner'; }, /docs\/theory\.md is pending OWNER review and cannot be guest-visible/],
    ['owner-confirmed without a date', m => { delete m.ownerConfirmed; }, /owner-confirmed but ownerConfirmed is not a valid YYYY-MM-DD date/],
    ['owner-confirmed with an impossible date', m => { m.ownerConfirmed = '2026-02-30'; }, /ownerConfirmed is not a valid/],
    ['owner-confirmed with a non-date', m => { m.ownerConfirmed = 'yes'; }, /ownerConfirmed is not a valid/],
    // Fails halfway, after pages were written: the partial output goes too.
    ['essential page excluded', m => { m.documents['LICENSE.md'].audience = 'private'; }, /Essential page is not guest-visible: LICENSE\.md/],
  ];
  for (const [name, change, error] of cases) {
    editManifest(dir, change);
    assertFailedWithoutOutput(dir, error, name);
    fs.writeFileSync(manifestPath(dir), original);
    assert.equal(build(dir).status, 0, `${name}: restored manifest builds again`);
  }
  fs.writeFileSync(path.join(dir, 'data/cases.json'), '{ not json');
  assertFailedWithoutOutput(dir, /JSON/, 'unreadable input before the policy loads');
});

test('OWNER review gate: a newly listed borderline document is published only once OWNER-confirmed', () => {
  const dir = sandboxWithOutput();
  const out = path.join(dir, '.site-dist');
  const file = 'docs/borderline-candidate.md';
  const marker = 'o1r1-borderline-marker-' + crypto.randomBytes(6).toString('hex');
  fs.writeFileSync(path.join(dir, file), `# Borderline candidate ${marker}\n\nResearch draft ${marker}.\n`);
  const entry = review => ({ audience: 'guest', class: 'research', review, reason: 'borderline research draft' });

  // Pending + guest: the build fails and nothing deployable is left.
  editManifest(dir, m => { m.documents[file] = entry('owner'); });
  assertFailedWithoutOutput(dir, /docs\/borderline-candidate\.md is pending OWNER review and cannot be guest-visible/, 'pending guest');

  // Pending + private: allowed, builds, and the file is nowhere in the output.
  editManifest(dir, m => { m.documents[file] = { ...entry('owner'), audience: 'private' }; });
  let result = build(dir);
  assert.equal(result.status, 0, result.stderr);
  for (const f of outputFiles(out)) assert.ok(!fs.readFileSync(path.join(out, f), 'utf8').includes(marker), `${f} holds the pending document`);

  // OWNER-confirmed guest: published in every guest form; the corpus is intact.
  editManifest(dir, m => { m.documents[file] = entry('owner-confirmed'); });
  result = build(dir);
  assert.equal(result.status, 0, result.stderr);
  const files = outputFiles(out);
  assert.ok(files.includes('read/docs/borderline-candidate.html') && files.includes('raw/' + file));
  assert.ok(fs.readFileSync(path.join(out, 'research.html'), 'utf8').includes('href="/read/docs/borderline-candidate.html"'));
  const index = JSON.parse(fs.readFileSync(path.join(out, 'search-index.json'), 'utf8'));
  assert.ok(index.some(r => r.url === '/read/docs/borderline-candidate.html' && r.text.includes(marker)));
  assert.deepEqual(files.filter(f => f.startsWith('read/')), [...policy.docs, file].map(f => docUrl(f).slice(1)).sort());
});

test('idempotent build with no stale files: a rebuild removes old internal output and is byte-identical', () => {
  const dir = sandbox();
  const out = path.join(dir, '.site-dist');
  assert.equal(build(dir).status, 0);
  const hash = () => outputFiles(out).map(f => f + ':' + crypto.createHash('sha256').update(fs.readFileSync(path.join(out, f))).digest('hex'));
  const first = hash();
  for (const stale of ['read/docs/VI-ATLAS-P2.6-ACCESS-HARDENING.html', 'raw/docs/private-access-v2.md', 'assets/manifest.json']) {
    fs.mkdirSync(path.dirname(path.join(out, stale)), { recursive: true });
    fs.writeFileSync(path.join(out, stale), 'stale');
  }
  assert.equal(build(dir).status, 0);
  assert.deepEqual(hash(), first);
});
