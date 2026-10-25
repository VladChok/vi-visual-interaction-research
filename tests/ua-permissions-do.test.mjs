// UA-2b-I1 — UaPermissionStore Durable Object, PermissionReader and
// PermissionWriter, [local-workerd]: the local Wrangler runtime (Miniflare /
// workerd) through Wrangler's test harness. No Cloudflare account, login,
// remote binding or deploy is involved; this is not a Cloudflare check.
//
// tests/fixtures/ua-permissions/ runs the production ua/permissions/worker.mjs
// unchanged, a Gateway caller bound to PermissionReader, an Admin caller bound
// to PermissionWriter, and deliberately misconfigured callers. Write keys are
// random per run and exist only in this process and the local runtime.
//
// The tests share one store (object `policy`) and run in order: each reads
// the head it builds on instead of assuming a number.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { createIdentityGate, GATE_REASONS as R, SESSION_COOKIE } from '../ua/identity/index.mjs';
import { CHANGE_RETENTION_MS, MAX_CHANGE_ROWS, MAX_DOCUMENT_BYTES, RETAINED_VERSIONS, canonicalJson } from '../ua/permissions/index.mjs';
import { digestOf, newChangeId, newTestKey, signEnvelope, writeKeys } from './fixtures/ua-permissions/signer.mjs';

// Local-only run: no usage metrics leave this machine.
process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE = 'tests/fixtures/ua-permissions';
const config = (name) => `${FIXTURE}/${name}.wrangler.jsonc`;
const WORKERS = ['permission', 'gateway', 'admin', 'bad-gateway-writer', 'bad-gateway-default', 'bad-gateway-do'];

const PERMISSION_SERVICE = 'ua-pstore-permissions';
const READER = 'PermissionReader';
const GATEWAY = 'ua-pstore-gateway';
const ADMIN = 'ua-pstore-admin';
const BAD_WRITER = 'ua-pstore-bad-writer';
const BAD_DEFAULT = 'ua-pstore-bad-default';
const BAD_DO = 'ua-pstore-bad-do';

const UNAVAILABLE = 'permissions_unavailable';
const NOT_IMPLEMENTED = /The RPC receiver does not implement the method/;

const POLICY_TEXT = fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-authz', 'base.policy.json'), 'utf8');
const ROUTES = JSON.parse(fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-identity', 'routes.json'), 'utf8'));
const ORIGIN = 'https://vi.example.test';
const ALICE = 'fixtureAlice0000000000';
const BOB = 'fixtureBob000000000000';
const ERIN = 'fixtureErin00000000000';
const START = '/apps/minecraft/servers/main/start';
const STATUS = '/apps/minecraft/servers/main/status';

// Test-only keys, fresh per run.
const K1 = newTestKey();
const K2 = newTestKey();

let server;
const inputs = (keys) => WORKERS.map((n) => (n === 'permission'
  ? { configPath: config(n), ...(keys === undefined ? {} : { secrets: { POLICY_WRITE_KEYS: keys } }) }
  : { configPath: config(n) }));

before(async () => {
  server = createTestHarness({ root, workers: inputs(writeKeys([[1, K1]])) });
  await server.listen();
});

after(async () => {
  await server?.close();
});

// ------------------------------------------------------------------ helpers

async function post(worker, pathname, body = {}) {
  const res = await server.getWorker(worker).fetch(`http://test.local${pathname}`, { method: 'POST', body: JSON.stringify(body) });
  return res.json();
}
const call = (worker, method, args = []) => post(worker, '/call', { method, args });
const directCall = (worker, method, args = []) => post(worker, '/do-call', { method, args });
const envOf = async (worker) => (await post(worker, '/env')).value.bindings;
const value = async (worker, method, args) => {
  const r = await call(worker, method, args);
  assert.equal(r.error, undefined, `${method}: ${r.error}`);
  return r.value;
};

const storage = () => server.getWorker(PERMISSION_SERVICE).getDurableObjectStorage('UA_PERMISSION_STORE', { name: 'policy' });
const sql = async (query, ...params) => (await storage()).exec(query, ...params);
const count = async (table, where = '1 = 1', ...params) => (await sql(`SELECT COUNT(*) AS n FROM ${table} WHERE ${where}`, ...params))[0].n;
const evict = () => server.getWorker(PERMISSION_SERVICE).evictDurableObject('UA_PERMISSION_STORE', { name: 'policy' });

const head = () => value(ADMIN, 'currentVersion');
const headDocument = async () => (await value(ADMIN, 'getVersion', [await head()])).document;

// The next document: the head document (or the base fixture for an empty
// store), renumbered, then changed by `mutate`.
async function nextDoc(mutate = () => {}) {
  const v = await head();
  const d = v === 0 ? JSON.parse(POLICY_TEXT) : structuredClone(await headDocument());
  d.policyVersion = v + 1;
  mutate(d);
  return d;
}

// replace() through the Admin caller, signed with a test key unless an
// explicit envelope is given. → the RPC answer: { value } or { error }.
async function replace(document, expected, { envelope, key = K1, keyVersion = 1, worker = ADMIN, ...sign } = {}) {
  const e = envelope !== undefined ? envelope : await signEnvelope({ document, expected, key, keyVersion, ...sign });
  return call(worker, 'replace', [document, expected, { envelope: e }]);
}
async function accepted(document, expected, opts) {
  const r = await replace(document, expected, opts);
  assert.equal(r.value?.ok, true, JSON.stringify(r));
  return r.value;
}

// Nothing at all may change: head, versions, change log, high-water marks.
async function stateFingerprint() {
  return JSON.stringify({
    head: await sql('SELECT policy_version FROM head'),
    versions: await sql('SELECT policy_version, digest FROM policy_version ORDER BY policy_version'),
    changes: await sql('SELECT change_id, outcome FROM change ORDER BY change_id'),
    marks: await sql('SELECT principal_id, high_water FROM principal_version ORDER BY principal_id'),
    meta: await sql('SELECT k, v FROM meta ORDER BY k'),
  });
}

// UA-2a: the unchanged identity gate, reading through the Gateway caller's
// adapter (createPermissionReader over its Reader binding) inside workerd.
const relayedReader = {
  async snapshot() {
    const r = await post(GATEWAY, '/adapter-snapshot');
    if (r.error !== undefined) throw new Error(r.error);
    return r.value;
  },
};
const projection = (userId) => ({ userId, sessionId: `session-of-${userId}`, deviceId: `device-of-${userId}`, status: 'active', createdAt: '2026-01-01T00:00:00.000Z', lastSeenAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-01-01T12:00:00.000Z' });
const TOKENS = { 'test-token-alice': projection(ALICE), 'test-token-bob': projection(BOB) };
const gate = createIdentityGate({
  sessionVerifier: { async validateSession(token) { return Object.hasOwn(TOKENS, token) ? TOKENS[token] : null; } },
  permissionStore: relayedReader,
  routes: ROUTES,
  expectedOrigin: ORIGIN,
});
function request(method, pathname, token) {
  const h = new Headers({ cookie: `${SESSION_COOKIE}=${token}` });
  if (method !== 'GET') h.set('origin', ORIGIN);
  return new Request(ORIGIN + pathname, { method, headers: h });
}
const authorize = (method, pathname, token) => gate.authorizeRequest(request(method, pathname, token));

// Isolation checks a UA-2c Gateway test would run (as in G0).
function readJsonc(file) {
  const text = fs.readFileSync(path.join(root, file), 'utf8');
  return JSON.parse(text.split('\n').filter((line) => !line.trimStart().startsWith('//')).join('\n'));
}
function staticViolations(file) {
  const c = readJsonc(file);
  const out = [];
  for (const b of c.durable_objects?.bindings ?? []) out.push(`holds_do_binding:${b.name}`);
  const toPermissions = (c.services ?? []).filter((s) => s.service === PERMISSION_SERVICE);
  for (const s of toPermissions) if (s.entrypoint !== READER) out.push(`wrong_entrypoint:${s.entrypoint ?? 'default'}`);
  if (!toPermissions.some((s) => s.entrypoint === READER)) out.push('reader_binding_missing');
  return out;
}
const WRITER_METHODS = ['replace', 'currentVersion', 'getVersion', 'listVersions'];
const FORBIDDEN = [...WRITER_METHODS, 'idFromName', 'get', 'getByName', 'PermissionWriter', 'UaPermissionStore', 'env', 'ctx', 'fetch'];
const unreachable = (r) => r.error !== undefined && (NOT_IMPLEMENTED.test(r.error) || r.error === 'not_callable' || r.error === 'binding_missing' || /does not export a fetch\(\) function/.test(r.error));

// ------------------------------------------------------------- empty store

test('[local-workerd] initial empty store: schema v1 created, snapshot unavailable, gate DENY 503', async () => {
  assert.deepEqual(await call(GATEWAY, 'snapshot'), { error: UNAVAILABLE });
  assert.equal(await head(), 0);
  assert.deepEqual(await value(ADMIN, 'listVersions', [{}]), []);
  assert.equal(await value(ADMIN, 'getVersion', [1]), null);
  assert.deepEqual(await sql("SELECT v FROM meta WHERE k = 'schema_version'"), [{ v: '1' }]);
  const tables = (await sql("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")).map((r) => r.name);
  for (const t of ['change', 'head', 'meta', 'policy_version', 'principal_version']) assert.ok(tables.includes(t), t);
  for (const t of ['change', 'head', 'policy_version', 'principal_version']) assert.equal(await count(t), 0, t);

  const res = await authorize('POST', START, 'test-token-alice');
  assert.equal(res.outcome, 'deny');
  assert.equal(res.status, 503);
  assert.equal(res.reason, R.PERMISSIONS_UNAVAILABLE);
});

// ---------------------------------------------------------- happy path

test('[local-workerd] valid first policy: version 1, whole snapshot, audit and high-water rows', async () => {
  // An authenticated but refused attempt on the empty store is audited and
  // leaves it empty: it neither initialises nor blocks initialisation.
  const rejected = await nextDoc((d) => { d.grants = 'all'; });
  assert.equal((await replace(rejected, 0)).value.reason, 'invalid_policy');
  assert.equal(await head(), 0);
  assert.deepEqual(await call(GATEWAY, 'snapshot'), { error: UNAVAILABLE });
  assert.deepEqual(await sql("SELECT v FROM meta WHERE k = 'policy_high_water'"), [{ v: '0' }]);

  const doc = await nextDoc();
  assert.equal(doc.policyVersion, 1);
  const changeId = newChangeId();
  const r = await accepted(doc, 0, { changeId });
  assert.deepEqual(r, { ok: true, policyVersion: 1, digest: await digestOf(doc), replayed: false });

  const snap = await value(GATEWAY, 'snapshot');
  assert.deepEqual(Object.keys(snap).sort(), ['document', 'policyVersion']);
  assert.equal(snap.policyVersion, 1);
  assert.equal(canonicalJson(snap.document), canonicalJson(doc));

  const v1 = await value(ADMIN, 'getVersion', [1]);
  assert.equal(v1.actor, 'owner-manager');
  assert.equal(v1.changeId, changeId);
  assert.equal(v1.digest, r.digest);
  const list = await value(ADMIN, 'listVersions', [{}]);
  assert.deepEqual(list.map((v) => [v.policyVersion, v.digest, v.changeId]), [[1, r.digest, changeId]]);
  assert.ok(!('document' in list[0]));
  // The change row holds ids and versions only — no document, MAC or key.
  const [row] = await sql("SELECT * FROM change WHERE outcome = 'accepted'");
  assert.deepEqual(Object.keys(row).sort(), ['actor', 'base_version', 'change_id', 'decided_at', 'digest', 'fingerprint', 'key_version', 'outcome', 'result_version']);
  assert.deepEqual([row.outcome, row.base_version, row.result_version, row.key_version], ['accepted', 0, 1, 1]);
  assert.deepEqual(await sql("SELECT v FROM meta WHERE k = 'policy_high_water'"), [{ v: '1' }]);
  assert.deepEqual(await sql('SELECT principal_id, high_water FROM principal_version ORDER BY principal_id'),
    Object.entries(doc.principals).map(([principal_id, p]) => ({ principal_id, high_water: p.permissionVersion })).sort((a, b) => (a.principal_id < b.principal_id ? -1 : 1)));
});

test('[local-workerd] UA-2a compatibility: the unchanged gate reads a fresh snapshot per request', async () => {
  assert.equal((await authorize('POST', START, 'test-token-alice')).outcome, 'allow');
  assert.equal((await authorize('GET', STATUS, 'test-token-bob')).outcome, 'allow');
  const bobStart = await authorize('POST', START, 'test-token-bob');
  assert.equal(bobStart.outcome, 'deny');
  assert.equal(bobStart.status, 403);

  // Remove Alice's player grant (raising her permissionVersion): the very
  // next request sees it — no cache anywhere between gate and SQLite.
  const v = await head();
  const doc = await nextDoc((d) => {
    d.grants = d.grants.filter((g) => g.grantId !== 'g-001');
    d.principals[ALICE].permissionVersion += 1;
  });
  await accepted(doc, v);
  const after = await authorize('POST', START, 'test-token-alice');
  assert.equal(after.outcome, 'deny');
  assert.equal(after.decision.reason, 'no_grant');
  assert.equal((await authorize('GET', STATUS, 'test-token-bob')).outcome, 'allow');

  // Put it back for the rest of the suite.
  await accepted(await nextDoc((d) => {
    d.grants.unshift(JSON.parse(POLICY_TEXT).grants.find((g) => g.grantId === 'g-001'));
    d.principals[ALICE].permissionVersion += 1;
  }), v + 1);
  assert.equal((await authorize('POST', START, 'test-token-alice')).outcome, 'allow');
});

// ---------------------------------------------------------------- refusals

test('[local-workerd] invalid, oversized and non-data documents: refused, policy untouched', async () => {
  const v = await head();
  const snapBefore = await value(GATEWAY, 'snapshot');
  const changesBefore = await count('change');

  const invalid = await nextDoc((d) => { d.grants = 'all'; });
  assert.deepEqual((await replace(invalid, v)).value, { ok: false, reason: 'invalid_policy', currentVersion: v, replayed: false });
  const unknownPrincipal = await nextDoc((d) => { d.grants.push({ ...d.grants[0], grantId: 'g-900', principalId: 'fixtureNobody000000000' }); });
  assert.equal((await replace(unknownPrincipal, v)).value.reason, 'invalid_policy');

  const huge = await nextDoc((d) => { d.padding = 'x'.repeat(MAX_DOCUMENT_BYTES); });
  assert.deepEqual((await replace(huge, v)).value, { ok: false, reason: 'document_too_large', currentVersion: v, replayed: false });

  // Authenticated refusals are recorded (audit), but no version is written.
  assert.equal(await count('change'), changesBefore + 3);
  assert.equal(await count('change', "outcome IN ('invalid_policy', 'document_too_large') AND result_version = ?", v), 3);
  assert.equal(await count('policy_version', 'policy_version > ?', v), 0);
  assert.equal(await head(), v);
  assert.deepEqual(await value(GATEWAY, 'snapshot'), snapBefore);

  // Not JSON data (a Date survives RPC): no digest exists, nothing recorded.
  const state = await stateFingerprint();
  const dated = await nextDoc();
  const envelope = await signEnvelope({ document: dated, expected: v, key: K1 });
  dated.generatedAt = new Date(0);
  assert.deepEqual((await replace(dated, v, { envelope })).value, { ok: false, reason: 'envelope_invalid' });
  assert.equal(await stateFingerprint(), state);
});

test('[local-workerd] digest mismatch, stale and not-next versions: refused without a write', async () => {
  const v = await head();
  const signedFor = await nextDoc();
  const sent = await nextDoc((d) => { d.grants = d.grants.filter((g) => g.grantId !== 'g-002'); d.principals[BOB].permissionVersion += 1; });
  let state = await stateFingerprint();
  // Envelope digest of one document, a different document sent.
  const envelope = await signEnvelope({ document: signedFor, expected: v, key: K1 });
  assert.deepEqual((await replace(sent, v, { envelope })).value, { ok: false, reason: 'envelope_invalid' });
  // A document numbered past the next version cannot carry a valid envelope.
  const skip = await nextDoc((d) => { d.policyVersion = v + 2; });
  assert.deepEqual((await replace(skip, v)).value, { ok: false, reason: 'envelope_invalid' });
  assert.deepEqual((await replace(skip, v + 1)).value, { ok: false, reason: 'version_conflict', currentVersion: v, replayed: false });
  assert.notEqual(await stateFingerprint(), state); // the authenticated conflict is audited
  state = await stateFingerprint();

  // Stale: expected one behind the head.
  const stale = await nextDoc((d) => { d.policyVersion = v; });
  assert.deepEqual((await replace(stale, v - 1)).value, { ok: false, reason: 'version_conflict', currentVersion: v, replayed: false });
  assert.equal(await head(), v);
  assert.equal(await count('policy_version', 'policy_version > ?', v), 0);
  assert.equal(await count('change'), JSON.parse(state).changes.length + 1);
});

test('[local-workerd] write envelope: expired, early, forged, tampered, unknown key or actor → envelope_invalid, nothing recorded', async () => {
  const v = await head();
  const doc = await nextDoc();
  const state = await stateFingerprint();
  const now = Date.now();
  const good = await signEnvelope({ document: doc, expected: v, key: K1 });
  const cases = {
    missing: undefined,
    null: null,
    expired: await signEnvelope({ document: doc, expected: v, key: K1, issuedAt: now - 10 * 60_000, lifetimeMs: 60_000 }),
    early: await signEnvelope({ document: doc, expected: v, key: K1, issuedAt: now + 5 * 60_000 }),
    wrongKey: await signEnvelope({ document: doc, expected: v, key: newTestKey() }),
    unknownKeyVersion: await signEnvelope({ document: doc, expected: v, key: K1, keyVersion: 7 }),
    wrongStore: await signEnvelope({ document: doc, expected: v, key: K1, store: 'vi-ua-permissions/policy/prod' }),
    actorNotAllowed: await signEnvelope({ document: doc, expected: v, key: K1, actor: 'owner-intruder' }),
    tamperedActor: { ...good, actor: 'owner-recovery' },
    tamperedMac: { ...good, mac: `${good.mac[0] === 'A' ? 'B' : 'A'}${good.mac.slice(1)}` },
    tooLong: await signEnvelope({ document: doc, expected: v, key: K1, lifetimeMs: 10 * 60_000 }),
    extraField: { ...good, note: 'x' },
    expectedMismatch: await signEnvelope({ document: doc, expected: v, key: K1, override: { expectedPolicyVersion: v - 1, nextPolicyVersion: v } }),
  };
  for (const [name, envelope] of Object.entries(cases)) {
    const r = await call(ADMIN, 'replace', [doc, v, envelope === undefined ? {} : { envelope }]);
    assert.deepEqual(r.value, { ok: false, reason: 'envelope_invalid' }, name);
  }
  assert.deepEqual((await call(ADMIN, 'replace', [doc, v])).value, { ok: false, reason: 'envelope_invalid' });
  assert.equal(await stateFingerprint(), state);
  // The valid one still works afterwards.
  assert.equal((await replace(doc, v, { envelope: good })).value.ok, true);
});

// --------------------------------------------------------------- concurrency

test('[local-workerd] concurrent CAS: two writers on one version → exactly one wins', async () => {
  const v = await head();
  const a = await nextDoc((d) => { d.applications.atlas.resourceTypes = ['site', 'cas-a']; });
  const b = await nextDoc((d) => { d.applications.atlas.resourceTypes = ['site', 'cas-b']; });
  const results = (await Promise.all([replace(a, v), replace(b, v)])).map((r) => r.value);
  assert.equal(results.filter((r) => r.ok).length, 1, JSON.stringify(results));
  assert.deepEqual(results.find((r) => !r.ok), { ok: false, reason: 'version_conflict', currentVersion: v + 1, replayed: false });
  assert.equal(await head(), v + 1);
  const winner = results[0].ok ? a : b;
  assert.equal(canonicalJson((await value(GATEWAY, 'snapshot')).document), canonicalJson(winner));
});

test('[local-workerd] 20 competing writes: one accepted, 19 version_conflict, version +1 exactly', async () => {
  const v = await head();
  const versionsBefore = await count('policy_version');
  const docs = await Promise.all(Array.from({ length: 20 }, () => nextDoc()));
  docs.forEach((d, i) => { d.applications.atlas.resourceTypes = ['site', `zone${i}`]; });
  const results = (await Promise.all(docs.map((d) => replace(d, v)))).map((r) => r.value ?? r);
  assert.equal(results.filter((r) => r.ok === true).length, 1, JSON.stringify(results));
  assert.equal(results.filter((r) => r.ok === false && r.reason === 'version_conflict' && r.currentVersion === v + 1).length, 19, JSON.stringify(results));
  assert.equal(await head(), v + 1);
  assert.equal(await count('policy_version'), Math.min(versionsBefore + 1, RETAINED_VERSIONS));
  const won = docs[results.findIndex((r) => r.ok)];
  assert.equal(canonicalJson((await value(GATEWAY, 'snapshot')).document), canonicalJson(won));
});

// -------------------------------------------------------------- idempotency

test('[local-workerd] idempotent retry: same changeId + same request → the previous result, re-signed or not', async () => {
  const v = await head();
  const doc = await nextDoc();
  const changeId = newChangeId();
  const envelope = await signEnvelope({ document: doc, expected: v, key: K1, changeId });
  const first = (await replace(doc, v, { envelope })).value;
  assert.equal(first.ok, true);
  const state = await stateFingerprint();

  assert.deepEqual((await replace(doc, v, { envelope })).value, { ...first, replayed: true });
  // Re-signed: new issuedAt / expiresAt, same request → same result.
  const resigned = await signEnvelope({ document: doc, expected: v, key: K1, changeId, issuedAt: Date.now() + 1000, lifetimeMs: 120_000 });
  assert.deepEqual((await replace(doc, v, { envelope: resigned })).value, { ...first, replayed: true });
  assert.equal(await stateFingerprint(), state);
  assert.equal(await head(), v + 1);

  // Concurrent identical retries: one decision, all the same answer.
  const w = await head();
  const doc2 = await nextDoc();
  const env2 = await signEnvelope({ document: doc2, expected: w, key: K1 });
  const many = (await Promise.all(Array.from({ length: 6 }, () => replace(doc2, w, { envelope: env2 })))).map((r) => r.value);
  assert.ok(many.every((r) => r.ok === true && r.policyVersion === w + 1), JSON.stringify(many));
  assert.equal(many.filter((r) => !r.replayed).length, 1);
  assert.equal(await count('change', 'change_id = ?', env2.changeId), 1);

  // A refused decision is replayed as the same refusal.
  const staleDoc = await nextDoc((d) => { d.policyVersion = w + 1; });
  const env3 = await signEnvelope({ document: staleDoc, expected: w, key: K1 });
  const refusal = (await replace(staleDoc, w, { envelope: env3 })).value;
  assert.deepEqual(refusal, { ok: false, reason: 'version_conflict', currentVersion: w + 1, replayed: false });
  assert.deepEqual((await replace(staleDoc, w, { envelope: env3 })).value, { ...refusal, replayed: true });
});

test('[local-workerd] reused changeId with a changed payload → idempotency_conflict, nothing written', async () => {
  const v = await head();
  const doc = await nextDoc();
  const changeId = newChangeId();
  await accepted(doc, v, { changeId });
  const state = await stateFingerprint();
  // Same changeId: another document, another base, another actor.
  const other = await nextDoc((d) => { d.applications.atlas.resourceTypes = ['site', 'other']; });
  assert.deepEqual((await replace(other, v + 1, { changeId })).value, { ok: false, reason: 'idempotency_conflict' });
  const otherBase = await nextDoc((d) => { d.policyVersion = v + 1; d.applications.atlas.resourceTypes = ['site', 'base']; });
  assert.deepEqual((await replace(otherBase, v, { changeId })).value, { ok: false, reason: 'idempotency_conflict' });
  assert.deepEqual((await replace(doc, v, { changeId, actor: 'owner-recovery' })).value, { ok: false, reason: 'idempotency_conflict' });
  assert.equal(await stateFingerprint(), state);
});

test('[local-workerd] replay never bypasses verification: an expired or forged retry is envelope_invalid', async () => {
  const v = await head();
  const doc = await nextDoc();
  const changeId = newChangeId();
  await accepted(doc, v, { changeId });
  const state = await stateFingerprint();
  const expired = await signEnvelope({ document: doc, expected: v, key: K1, changeId, issuedAt: Date.now() - 10 * 60_000, lifetimeMs: 60_000 });
  assert.deepEqual((await replace(doc, v, { envelope: expired })).value, { ok: false, reason: 'envelope_invalid' });
  const forged = await signEnvelope({ document: doc, expected: v, key: newTestKey(), changeId });
  assert.deepEqual((await replace(doc, v, { envelope: forged })).value, { ok: false, reason: 'envelope_invalid' });
  // A conflicting payload with a bad MAC learns nothing either.
  const other = await nextDoc((d) => { d.applications.atlas.resourceTypes = ['site', 'probe']; });
  const probe = await signEnvelope({ document: other, expected: v + 1, key: newTestKey(), changeId });
  assert.deepEqual((await replace(other, v + 1, { envelope: probe })).value, { ok: false, reason: 'envelope_invalid' });
  assert.equal(await stateFingerprint(), state);
});

// ---------------------------------------------------------------- rotation

test('[local-workerd] secret rotation: {1} → {1,2} → {2}; a retired key stops working; no keys → unavailable', async () => {
  const doc0 = await nextDoc();
  const v0 = await head();
  const rotatedId = newChangeId();
  await accepted(doc0, v0, { changeId: rotatedId });

  await server.update({ root, workers: inputs(writeKeys([[1, K1], [2, K2]])) });
  let v = await head();
  assert.equal(v, v0 + 1); // storage survives the reload
  await accepted(await nextDoc(), v, { key: K1, keyVersion: 1 });
  await accepted(await nextDoc(), v + 1, { key: K2, keyVersion: 2 });
  // Key 2 with the version-1 label (and vice versa) does not verify.
  assert.equal((await replace(await nextDoc(), v + 2, { key: K2, keyVersion: 1 })).value.reason, 'envelope_invalid');
  // A retry re-signed with the new key is still the same request.
  assert.deepEqual((await replace(doc0, v0, { changeId: rotatedId, key: K2, keyVersion: 2 })).value, { ok: true, policyVersion: v0 + 1, digest: await digestOf(doc0), replayed: true });

  await server.update({ root, workers: inputs(writeKeys([[2, K2]])) });
  v = await head();
  const state = await stateFingerprint();
  assert.deepEqual((await replace(await nextDoc(), v, { key: K1, keyVersion: 1 })).value, { ok: false, reason: 'envelope_invalid' });
  assert.equal(await stateFingerprint(), state);
  await accepted(await nextDoc(), v, { key: K2, keyVersion: 2 });

  // Missing or malformed write configuration: writes fail closed, reads go on.
  for (const keys of [undefined, 'not-json', writeKeys([[1, 'short']]), writeKeys([[1, K1], [2, K2], [3, newTestKey()]])]) {
    await server.update({ root, workers: inputs(keys) });
    v = await head();
    assert.deepEqual(await replace(await nextDoc(), v, { key: K2, keyVersion: 2 }), { error: UNAVAILABLE }, String(keys));
    assert.equal((await value(GATEWAY, 'snapshot')).policyVersion, v);
  }
  await server.update({ root, workers: inputs(writeKeys([[1, K1]])) });
  await accepted(await nextDoc(), await head());
});

// ---------------------------------------------------- permissionVersion (D6)

test('[local-workerd] principal permissionVersion: must rise with a change, never falls, survives removal', async () => {
  let v = await head();
  const marks = async () => Object.fromEntries((await sql('SELECT principal_id, high_water FROM principal_version')).map((r) => [r.principal_id, r.high_water]));
  const alice = (await headDocument()).principals[ALICE].permissionVersion;

  // Alice loses a grant but keeps her number → refused.
  const silent = await nextDoc((d) => { d.grants = d.grants.filter((g) => g.grantId !== 'g-006'); });
  assert.equal((await replace(silent, v)).value.reason, 'invalid_policy');
  // A decrease without any grant change → refused.
  assert.equal((await replace(await nextDoc((d) => { d.principals[BOB].permissionVersion -= 1; }), v)).value.reason, 'invalid_policy');
  assert.equal(await head(), v);

  // Raised → accepted, and the high-water mark follows.
  silent.principals[ALICE].permissionVersion = alice + 1;
  await accepted(silent, v);
  v += 1;
  assert.equal((await marks())[ALICE], alice + 1);

  // Erin removed (with her grants), then re-added with a lower number → refused.
  const erin = (await headDocument()).principals[ERIN].permissionVersion;
  await accepted(await nextDoc((d) => { delete d.principals[ERIN]; d.grants = d.grants.filter((g) => g.principalId !== ERIN); }), v);
  v += 1;
  assert.equal((await marks())[ERIN], erin);
  const back = await nextDoc((d) => {
    d.principals[ERIN] = { permissionVersion: 1 };
    d.grants.push({ grantId: 'g-104', principalId: ERIN, applicationId: 'minecraft', role: 'viewer', resourceId: 'minecraft:server/main' });
  });
  assert.equal((await replace(back, v)).value.reason, 'invalid_policy');
  back.principals[ERIN].permissionVersion = erin; // equal is not enough: her permissions changed
  assert.equal((await replace(back, v)).value.reason, 'invalid_policy');
  back.principals[ERIN].permissionVersion = erin + 1;
  await accepted(back, v);
  assert.equal((await marks())[ERIN], erin + 1);
  // The gate sees the new number in the Principal it builds.
  assert.equal((await value(GATEWAY, 'snapshot')).document.principals[ERIN].permissionVersion, erin + 1);
});

// ------------------------------------------------------- restart and faults

test('[local-workerd] snapshot after restart: the same whole version, read back from SQLite', async () => {
  const before = await value(GATEWAY, 'snapshot');
  const v = await head();
  await evict();
  assert.deepEqual(await value(GATEWAY, 'snapshot'), before);
  assert.equal(await head(), v);
  await accepted(await nextDoc(), v);
  await evict();
  assert.equal((await value(GATEWAY, 'snapshot')).policyVersion, v + 1);
});

test('[local-workerd] migration fault: a schema too new or unreadable fails closed, writes nothing, gate DENY 503', async () => {
  const v = await head();
  const state = await stateFingerprint();
  for (const planted of ['99', 'abc']) {
    await sql("UPDATE meta SET v = ? WHERE k = 'schema_version'", planted);
    for (const live of [true, false]) {
      if (!live) await evict(); // the constructor's migration refuses too
      assert.deepEqual(await call(GATEWAY, 'snapshot'), { error: UNAVAILABLE }, planted);
      assert.deepEqual(await call(ADMIN, 'currentVersion'), { error: UNAVAILABLE }, planted);
      assert.deepEqual(await replace(await nextDocFromText(v), v), { error: UNAVAILABLE }, planted);
      const res = await authorize('POST', START, 'test-token-alice');
      assert.deepEqual([res.outcome, res.status, res.reason], ['deny', 503, R.PERMISSIONS_UNAVAILABLE]);
    }
    await sql("UPDATE meta SET v = '1' WHERE k = 'schema_version'");
    await evict();
    assert.equal(await stateFingerprint(), state);
    assert.equal(await head(), v);
  }
  assert.equal((await authorize('POST', START, 'test-token-alice')).outcome, 'allow');
});

// nextDoc() needs a readable store; under a planted fault, build from the
// last snapshot text kept by the test instead.
let lastGood = null;
async function nextDocFromText(v) {
  const d = structuredClone(lastGood ?? JSON.parse(POLICY_TEXT));
  d.policyVersion = v + 1;
  return d;
}

test('[local-workerd] digest mismatch at rest: a tampered stored version is never served or built on', async () => {
  const v = await head();
  lastGood = await headDocument();
  const [row] = await sql('SELECT document FROM policy_version WHERE policy_version = ?', v);
  await sql('UPDATE policy_version SET document = ? WHERE policy_version = ?', row.document.replace('"viewer"', '"player"'), v);
  assert.deepEqual(await call(GATEWAY, 'snapshot'), { error: UNAVAILABLE });
  assert.deepEqual(await call(ADMIN, 'getVersion', [v]), { error: UNAVAILABLE });
  const changes = await count('change');
  assert.deepEqual(await replace(await nextDocFromText(v), v), { error: UNAVAILABLE });
  assert.equal(await count('change'), changes);
  assert.equal((await authorize('GET', STATUS, 'test-token-bob')).status, 503);
  await sql('UPDATE policy_version SET document = ? WHERE policy_version = ?', row.document, v);
  assert.equal((await value(GATEWAY, 'snapshot')).policyVersion, v);
});

test('[local-workerd] store unavailable → DENY: every fault reaches the gate as 503 permissions_unavailable', async () => {
  const v = await head();
  const [h] = await sql('SELECT policy_version, updated_at FROM head');
  await sql('DELETE FROM head');
  assert.deepEqual(await call(GATEWAY, 'snapshot'), { error: UNAVAILABLE });
  assert.deepEqual(await post(GATEWAY, '/adapter-snapshot'), { error: UNAVAILABLE });
  const res = await authorize('POST', START, 'test-token-alice');
  assert.deepEqual([res.outcome, res.status, res.reason], ['deny', 503, R.PERMISSIONS_UNAVAILABLE]);
  await sql('INSERT INTO head (id, policy_version, updated_at) VALUES (1, ?, ?)', h.policy_version, h.updated_at);
  assert.equal(await head(), v);
  assert.equal((await authorize('POST', START, 'test-token-alice')).outcome, 'allow');
});

// -------------------------------------------------------- rollback, retention

test('[local-workerd] rollback by forward write: an old document becomes a NEW version number', async () => {
  const target = await head();
  const old = await value(ADMIN, 'getVersion', [target]);
  // Move on: remove Bob's grant.
  await accepted(await nextDoc((d) => { d.grants = d.grants.filter((g) => g.principalId !== BOB); d.principals[BOB].permissionVersion += 1; }), target);
  const v = target + 1;
  assert.equal((await authorize('GET', STATUS, 'test-token-bob')).outcome, 'deny');

  // A plain copy of the old document would lower Bob's number → refused.
  const copy = { ...structuredClone(old.document), policyVersion: v + 1 };
  assert.equal((await replace(copy, v)).value.reason, 'invalid_policy');
  copy.principals[BOB].permissionVersion = (await headDocument()).principals[BOB].permissionVersion + 1;
  const r = await accepted(copy, v);
  assert.equal(r.policyVersion, v + 1);
  assert.equal((await authorize('GET', STATUS, 'test-token-bob')).outcome, 'allow');
  // History is untouched: both earlier versions still read as they were.
  assert.equal((await value(ADMIN, 'getVersion', [target])).digest, old.digest);
  assert.ok(await value(ADMIN, 'getVersion', [v]));
  assert.deepEqual((await value(ADMIN, 'listVersions', [{ limit: 3 }])).map((x) => x.policyVersion), [v + 1, v, target]);
});

test('[local-workerd] retention boundary: 50 versions kept, head never pruned, versions never reused', async () => {
  while ((await head()) < RETAINED_VERSIONS + 5) await accepted(await nextDoc(), await head());
  const v = await head();
  assert.equal(await count('policy_version'), RETAINED_VERSIONS);
  assert.deepEqual(await sql('SELECT MIN(policy_version) AS lo, MAX(policy_version) AS hi FROM policy_version'), [{ lo: v - RETAINED_VERSIONS + 1, hi: v }]);
  assert.equal(await value(ADMIN, 'getVersion', [v - RETAINED_VERSIONS]), null);
  assert.ok(await value(ADMIN, 'getVersion', [v - RETAINED_VERSIONS + 1]));
  const page = await value(ADMIN, 'listVersions', [{ limit: 50 }]);
  assert.equal(page.length, RETAINED_VERSIONS);
  assert.equal(page[0].policyVersion, v);
  assert.deepEqual((await value(ADMIN, 'listVersions', [{ before: v - 47 }])).map((x) => x.policyVersion), [v - 48, v - 49]);
  for (const bad of [{ limit: 51 }, { limit: 0 }, { before: 0 }, { limit: '5' }]) assert.deepEqual(await call(ADMIN, 'listVersions', [bad]), { error: UNAVAILABLE }, JSON.stringify(bad));

  // A pruned number is never handed out again: the next write is v + 1.
  const r = await accepted(await nextDoc(), v);
  assert.equal(r.policyVersion, v + 1);
  assert.equal(await count('policy_version'), RETAINED_VERSIONS);
  assert.equal((await value(GATEWAY, 'snapshot')).policyVersion, v + 1);
  // A stale write aimed at a pruned version is a plain conflict.
  assert.equal((await replace(await nextDoc((d) => { d.policyVersion = 2; }), 1)).value.reason, 'version_conflict');
});

test('[local-workerd] change-log retention: 30 days, row cap, never inside the replay window, never a referenced row', async () => {
  const now = Date.now();
  // Age every row: referenced ones must stay, unreferenced ones go.
  await sql('UPDATE change SET decided_at = decided_at - ?', CHANGE_RETENTION_MS + 60_000);
  const referenced = await count('change', 'change_id IN (SELECT change_id FROM policy_version)');
  assert.ok((await count('change')) > referenced);
  await accepted(await nextDoc(), await head());
  // Left: the 50 rows of the retained versions (the pruned version's row went with it).
  assert.equal(await count('change'), RETAINED_VERSIONS);
  assert.equal(await count('change', 'change_id NOT IN (SELECT change_id FROM policy_version)'), 0);

  // Row cap, phase 1: MAX_CHANGE_ROWS fresh rows push the log over the cap,
  // but every one is inside the replay window, so none may go yet.
  const plant = (n, prefix, at) => sql(
    `INSERT INTO change (change_id, fingerprint, actor, key_version, base_version, outcome, result_version, digest, decided_at)
     WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM seq WHERE i < ?)
     SELECT printf('%s%06d', ?, i), printf('%064d', 0), 'owner-manager', 1, 0, 'version_conflict', 0, printf('%064d', 0), ? FROM seq`,
    n, prefix, at,
  );
  await plant(MAX_CHANGE_ROWS, 'planted-', Date.now());
  await accepted(await nextDoc(), await head());
  assert.equal(await count('change', "change_id LIKE 'planted-%'"), MAX_CHANGE_ROWS);
  assert.equal(await count('change'), MAX_CHANGE_ROWS + RETAINED_VERSIONS);
  // Phase 2: an hour later they may go, oldest first, down to the cap —
  // never a row a retained version references.
  await sql("UPDATE change SET decided_at = ? WHERE change_id LIKE 'planted-%'", now - 60 * 60_000);
  await accepted(await nextDoc(), await head());
  assert.equal(await count('change'), MAX_CHANGE_ROWS);
  assert.equal(await count('change', "change_id LIKE 'planted-%'"), MAX_CHANGE_ROWS - RETAINED_VERSIONS);
  assert.equal(await count('change', 'change_id IN (SELECT change_id FROM policy_version)'), RETAINED_VERSIONS);
  await sql("DELETE FROM change WHERE change_id LIKE 'planted-%'");
});


// ------------------------------------------------- state consistency (F01)

const highWater = async () => Number((await sql("SELECT v FROM meta WHERE k = 'policy_high_water'"))[0]?.v);

// Every method fails closed, the gate denies, and nothing is written.
async function assertFaulted(label, v) {
  const state = await stateFingerprint();
  assert.deepEqual(await call(GATEWAY, 'snapshot'), { error: UNAVAILABLE }, label);
  for (const [method, args] of [['currentVersion', []], ['getVersion', [Math.max(1, v)]], ['listVersions', [{}]]]) {
    assert.deepEqual(await call(ADMIN, method, args), { error: UNAVAILABLE }, `${label}: ${method}`);
  }
  // A signed re-initialisation (expected 0, every number raised) and a
  // signed write on top of the last known version are both refused.
  const fresh = JSON.parse(POLICY_TEXT);
  fresh.policyVersion = 1;
  for (const p of Object.values(fresh.principals)) p.permissionVersion += 100;
  assert.deepEqual(await replace(fresh, 0), { error: UNAVAILABLE }, `${label}: bootstrap`);
  if (v > 0) assert.deepEqual(await replace({ ...fresh, policyVersion: v + 1 }, v), { error: UNAVAILABLE }, `${label}: next`);
  const res = await authorize('POST', START, 'test-token-alice');
  assert.deepEqual([res.outcome, res.status, res.reason], ['deny', 503, R.PERMISSIONS_UNAVAILABLE], label);
  assert.equal(await stateFingerprint(), state, label);
}

test('[local-workerd] F01 head lost with history left: no re-initialisation, pruned numbers never reused', async () => {
  const v = await head();
  assert.ok(v > RETAINED_VERSIONS, 'version 1 has been pruned');
  assert.equal(await count('policy_version', 'policy_version = 1'), 0);
  assert.equal(await highWater(), v);
  const [h] = await sql('SELECT policy_version, updated_at FROM head');
  await sql('DELETE FROM head');
  await assertFaulted('head lost', v);
  await evict(); // a restart does not "forget" the history either
  await assertFaulted('head lost after restart', v);
  assert.equal(await count('policy_version', 'policy_version = 1'), 0);
  await sql('INSERT INTO head (id, policy_version, updated_at) VALUES (1, ?, ?)', h.policy_version, h.updated_at);
  assert.equal(await head(), v);
  assert.equal((await authorize('POST', START, 'test-token-alice')).outcome, 'allow');
});

test('[local-workerd] F01 head rewound to an older retained version: fault, never served', async () => {
  const v = await head();
  assert.ok(await value(ADMIN, 'getVersion', [v - 1]));
  await sql('UPDATE head SET policy_version = ?', v - 1);
  // Neither the rewound head nor a write that "continues" from it.
  await assertFaulted('head rewound', v - 1);
  await sql('UPDATE head SET policy_version = ?', v);
  assert.equal(await head(), v);
});

test('[local-workerd] F01 policy high-water counter: missing, unreadable, behind or ahead of the head is a fault', async () => {
  const v = await head();
  for (const planted of [String(v - 1), String(v + 5), '0', 'x', '-1', '1e3', ' 7']) {
    await sql("UPDATE meta SET v = ? WHERE k = 'policy_high_water'", planted);
    await assertFaulted(`high-water ${JSON.stringify(planted)}`, v);
  }
  await sql("DELETE FROM meta WHERE k = 'policy_high_water'");
  await assertFaulted('high-water missing', v);
  await sql("INSERT INTO meta (k, v) VALUES ('policy_high_water', ?)", String(v));
  // A stray version row above the head breaks the "head is newest" rule.
  const [top] = await sql('SELECT * FROM policy_version WHERE policy_version = ?', v);
  await sql('INSERT INTO change (change_id, fingerprint, actor, key_version, base_version, outcome, result_version, digest, decided_at) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)',
    'planted-stray-version-01', '0'.repeat(64), 'owner-manager', v, 'accepted', v + 1, top.digest, Date.now());
  await sql('INSERT INTO policy_version (policy_version, document, byte_length, digest, change_id, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    v + 1, top.document, top.byte_length, top.digest, 'planted-stray-version-01', Date.now());
  await assertFaulted('stray newer version', v);
  await sql('DELETE FROM policy_version WHERE policy_version = ?', v + 1);
  await sql("DELETE FROM change WHERE change_id = 'planted-stray-version-01'");
  // Restored: the counter follows every accepted write.
  const r = await accepted(await nextDoc(), v);
  assert.equal(r.policyVersion, v + 1);
  assert.equal(await highWater(), v + 1);
});

// --------------------------------------------------------------- isolation

test('[local-workerd] Reader cannot mutate: the Gateway binding reaches snapshot() and nothing else', async () => {
  assert.deepEqual(await envOf(GATEWAY), ['PERMISSIONS']);
  assert.deepEqual(staticViolations(config('gateway')), []);
  const state = await stateFingerprint();
  const v = await head();
  const doc = await nextDoc();
  const envelope = await signEnvelope({ document: doc, expected: v, key: K1 });
  const argsFor = { replace: [doc, v, { envelope }], getVersion: [v], idFromName: ['policy'], get: ['policy'], getByName: ['policy'], fetch: ['http://internal.test/'] };
  // Even a VALID envelope cannot be used through the Reader.
  for (const method of FORBIDDEN) assert.ok(unreachable(await call(GATEWAY, method, argsFor[method] ?? [])), method);
  assert.equal((await directCall(GATEWAY, 'replace', argsFor.replace)).error, 'binding_missing');
  assert.equal(await stateFingerprint(), state);
  assert.deepEqual(Object.keys(await value(GATEWAY, 'snapshot')).sort(), ['document', 'policyVersion']);
  // The Permission Worker has no HTTP surface.
  for (const method of ['GET', 'POST', 'PUT']) {
    const res = await server.getWorker(PERMISSION_SERVICE).fetch('http://test.local/replace', { method, body: method === 'GET' ? undefined : '{}' });
    assert.equal(res.status, 404, method);
  }
});

test('[local-workerd] Gateway cannot reach Writer: misconfigurations are flagged, and the envelope still holds', async () => {
  assert.deepEqual(staticViolations(config('bad-gateway-writer')), ['wrong_entrypoint:PermissionWriter', 'reader_binding_missing']);
  assert.deepEqual(staticViolations(config('bad-gateway-default')), ['wrong_entrypoint:default', 'reader_binding_missing']);
  assert.deepEqual(staticViolations(config('bad-gateway-do')), ['holds_do_binding:STORE_DIRECT', 'reader_binding_missing']);
  assert.deepEqual(staticViolations(config('admin')), ['wrong_entrypoint:PermissionWriter', 'reader_binding_missing']); // an Admin config is not a Gateway config

  const state = await stateFingerprint();
  const v = await head();
  const doc = await nextDoc();
  // Writer-bound Gateway: replace() is reachable, but without a key it is refused.
  assert.ok(!unreachable(await call(BAD_WRITER, 'currentVersion')));
  assert.deepEqual((await call(BAD_WRITER, 'replace', [doc, v, {}])).value, { ok: false, reason: 'envelope_invalid' });
  assert.deepEqual((await replace(doc, v, { worker: BAD_WRITER, key: newTestKey() })).value, { ok: false, reason: 'envelope_invalid' });
  // Default-bound Gateway: the default export has no RPC methods, only a 404 fetch.
  assert.ok(unreachable(await call(BAD_DEFAULT, 'snapshot')));
  assert.ok(unreachable(await call(BAD_DEFAULT, 'replace', [doc, v, {}])));
  // A Gateway holding the DO binding can call the object directly — which
  // is why the static check forbids it — yet still needs a signed envelope.
  assert.deepEqual(await envOf(BAD_DO), ['STORE_DIRECT']);
  assert.equal((await directCall(BAD_DO, 'currentVersion')).value, v);
  assert.deepEqual((await directCall(BAD_DO, 'replace', [doc, v, {}])).value, { ok: false, reason: 'envelope_invalid' });
  assert.equal(await stateFingerprint(), state);
});

// Runs last: it empties the store on purpose.
test('[local-workerd] F01 empty means brand-new: any single leftover blocks initialisation', async () => {
  await sql('DELETE FROM head');
  await sql('DELETE FROM policy_version');
  await sql('DELETE FROM principal_version');
  await sql('DELETE FROM change');
  await sql("UPDATE meta SET v = '0' WHERE k = 'policy_high_water'");
  assert.equal(await head(), 0); // truly empty again
  const changeRow = (id, outcome) => sql('INSERT INTO change (change_id, fingerprint, actor, key_version, base_version, outcome, result_version, digest, decided_at) VALUES (?, ?, ?, 1, 0, ?, ?, ?, ?)',
    id, '0'.repeat(64), 'owner-manager', outcome, outcome === 'accepted' ? 1 : 0, '0'.repeat(64), Date.now());
  const leftovers = {
    'policy high-water': [() => sql("UPDATE meta SET v = '3' WHERE k = 'policy_high_water'"), () => sql("UPDATE meta SET v = '0' WHERE k = 'policy_high_water'")],
    // Unreadable or missing is never read as "0, so empty".
    'policy high-water unreadable': [() => sql("UPDATE meta SET v = 'x' WHERE k = 'policy_high_water'"), () => sql("UPDATE meta SET v = '0' WHERE k = 'policy_high_water'")],
    'policy high-water missing': [() => sql("DELETE FROM meta WHERE k = 'policy_high_water'"), () => sql("INSERT INTO meta (k, v) VALUES ('policy_high_water', '0')")],
    'principal high-water': [() => sql("INSERT INTO principal_version (principal_id, high_water) VALUES ('fixtureAlice0000000000', 3)"), () => sql('DELETE FROM principal_version')],
    'accepted change': [() => changeRow('planted-accepted-0001', 'accepted'), () => sql('DELETE FROM change')],
    'version row': [async () => {
      await changeRow('planted-version-00001', 'version_conflict');
      await sql("INSERT INTO policy_version (policy_version, document, byte_length, digest, change_id, created_at) VALUES (2, '{}', 2, ?, 'planted-version-00001', ?)", '0'.repeat(64), Date.now());
    }, async () => { await sql('DELETE FROM policy_version'); await sql('DELETE FROM change'); }],
  };
  for (const [label, [plant, remove]] of Object.entries(leftovers)) {
    await plant();
    await assertFaulted(label, 0);
    await remove();
    assert.equal(await head(), 0, label);
  }
  // A refused change alone is only audit: the store is still empty.
  await changeRow('planted-refused-00001', 'version_conflict');
  assert.equal(await head(), 0);
  // And a genuine first write initialises it.
  assert.equal((await accepted(await nextDoc(), 0)).policyVersion, 1);
  assert.equal(await highWater(), 1);
});
