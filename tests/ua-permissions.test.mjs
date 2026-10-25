// UA-2b-I1 — PermissionStore pure logic, [unit] (Node only). The Durable
// Object and the entrypoints are exercised in tests/ua-permissions-do.test.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  CLOCK_SKEW_MS, MAX_DOCUMENT_BYTES, MAX_ENVELOPE_LIFETIME_MS, REFUSALS,
  canonicalJson, fingerprintInput, parseEnvelope, permissionVersionProblems, sha256Hex, signingInput, validateDocument,
} from '../ua/permissions/index.mjs';
import { parseWriteKeys, verifyEnvelope } from '../ua/permissions/core.mjs';
import { createPermissionReader } from '../ua/permissions/adapter.mjs';
import { TEST_ACTOR, TEST_STORE_ID, digestOf, newTestKey, signEnvelope } from './fixtures/ua-permissions/signer.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const POLICY_TEXT = fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-authz', 'base.policy.json'), 'utf8');
const policy = (v = 1) => ({ ...JSON.parse(POLICY_TEXT), policyVersion: v });

const ALICE = 'fixtureAlice0000000000';
const BOB = 'fixtureBob000000000000';
const ERIN = 'fixtureErin00000000000';

const KEY = newTestKey();
const keys = new Map([[1, Buffer.from(KEY, 'base64url')]]);

async function context(document, expected, extra = {}) {
  return {
    storeId: TEST_STORE_ID, actors: new Set([TEST_ACTOR]), keys,
    digest: await digestOf(document), expectedPolicyVersion: expected, documentPolicyVersion: document.policyVersion, now: Date.now(),
    ...extra,
  };
}
const verify = async (raw, document, expected, extra) => verifyEnvelope(parseEnvelope(raw), await context(document, expected, extra));

// ----------------------------------------------------------- canonical JSON

test('[unit] canonicalJson: sorted keys, no whitespace, JSON data only', () => {
  assert.equal(canonicalJson({ b: 1, a: [true, null, 'x', { d: 2, c: 1 }] }), '{"a":[true,null,"x",{"c":1,"d":2}],"b":1}');
  assert.equal(canonicalJson(JSON.parse('{"z":1,"a":2}')), canonicalJson({ a: 2, z: 1 }));
  for (const bad of [undefined, () => 1, Symbol('s'), NaN, Infinity, new Date(0), new Map(), { a: undefined }, [1, undefined], { [Symbol('k')]: 1 }, 10n]) {
    assert.throws(() => canonicalJson(bad), TypeError, String(bad?.toString?.() ?? bad));
  }
  let deep = 0;
  for (let i = 0; i < 70; i++) deep = [deep];
  assert.throws(() => canonicalJson(deep), TypeError);
});

test('[unit] validateDocument: compilePolicy() decides, after the byte cap', () => {
  assert.deepEqual(validateDocument(policy()).refusal, null);
  assert.equal(validateDocument(policy()).canonical, canonicalJson(policy()));
  assert.equal(validateDocument({ ...policy(), grants: 'all' }).refusal, REFUSALS.INVALID_POLICY);
  assert.equal(validateDocument({ ...policy(), schema: 'ua.policy/2' }).refusal, REFUSALS.INVALID_POLICY);
  assert.equal(validateDocument({ ...policy(), surprise: true }).refusal, REFUSALS.INVALID_POLICY);
  const huge = { ...policy(), padding: 'x'.repeat(MAX_DOCUMENT_BYTES) };
  assert.equal(validateDocument(huge).refusal, REFUSALS.DOCUMENT_TOO_LARGE);
  assert.deepEqual(validateDocument({ when: new Date(0) }), { canonical: null, refusal: REFUSALS.INVALID_POLICY });
});

// ----------------------------------------------------------------- envelope

test('[unit] signingInput: exactly the 11 R1 lines; fingerprint drops iat, exp and kv', async () => {
  const doc = policy(1);
  const e = await signEnvelope({ document: doc, expected: 0, key: KEY, changeId: 'test-change-0000000001', issuedAt: 1000, lifetimeMs: 5000 });
  assert.equal(signingInput(e), [
    'ua.pstore.envelope/1', 'operation=policy.replace', `store=${TEST_STORE_ID}`, 'expected=0', 'next=1',
    `digest=${await digestOf(doc)}`, 'change=test-change-0000000001', `actor=${TEST_ACTOR}`, 'iat=1000', 'exp=6000', 'kv=1',
  ].join('\n'));
  const resigned = await signEnvelope({ document: doc, expected: 0, key: newTestKey(), keyVersion: 2, changeId: 'test-change-0000000002', issuedAt: 9000 });
  assert.equal(fingerprintInput(e), fingerprintInput(resigned));
  const other = await signEnvelope({ document: policy(1), expected: 0, key: KEY, actor: 'owner-recovery' });
  assert.notEqual(fingerprintInput(e), fingerprintInput(other));
  assert.equal(await sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('[unit] parseEnvelope: exact keys, own data properties, every grammar', async () => {
  const good = await signEnvelope({ document: policy(1), expected: 0, key: KEY });
  assert.ok(Object.isFrozen(parseEnvelope(good)));
  assert.equal(parseEnvelope(null), null);
  assert.equal(parseEnvelope([good]), null);
  const { mac, ...missing } = good;
  assert.equal(parseEnvelope(missing), null, mac);
  assert.equal(parseEnvelope({ ...good, extra: 1 }), null);
  assert.equal(parseEnvelope(Object.defineProperty({ ...good }, 'actor', { get: () => TEST_ACTOR, enumerable: true })), null);
  assert.equal(parseEnvelope(Object.create({ ...good })), null);
  const bad = {
    format: 'ua.pstore.envelope/2', operation: 'policy.delete', store: 'Vi/policy/test', expectedPolicyVersion: -1,
    nextPolicyVersion: good.expectedPolicyVersion + 2, nextDigest: 'A'.repeat(64), changeId: 'short', actor: 'Owner',
    issuedAt: 1.5, expiresAt: good.issuedAt + MAX_ENVELOPE_LIFETIME_MS + 1, keyVersion: 0, mac: `${good.mac}=`,
  };
  for (const [field, value] of Object.entries(bad)) assert.equal(parseEnvelope({ ...good, [field]: value }), null, field);
  for (const field of ['actor', 'store', 'changeId']) assert.equal(parseEnvelope({ ...good, [field]: `${good[field]}\nkv=9` }), null, field);
  assert.equal(parseEnvelope({ ...good, expiresAt: good.issuedAt }), null);
});

test('[unit] verifyEnvelope: valid MAC over the bound request, nothing else', async () => {
  const doc = policy(1);
  const good = await signEnvelope({ document: doc, expected: 0, key: KEY });
  assert.equal(await verify(good, doc, 0), true);

  // Every signed field is covered: change one after signing → MAC fails.
  const tampered = { changeId: 'test-other-change-000000', actor: 'owner-recovery', issuedAt: good.issuedAt - 1, expiresAt: good.expiresAt - 1 };
  for (const [field, value] of Object.entries(tampered)) {
    const e = { ...good, [field]: value };
    assert.equal(await verify(e, doc, 0, { actors: new Set([TEST_ACTOR, 'owner-recovery']) }), false, field);
  }
  // Bound to the document, the expected version, the store and the allowlist.
  assert.equal(await verify(good, { ...doc, grants: [] }, 0), false);
  assert.equal(await verify(good, doc, 1), false);
  assert.equal(await verify(good, doc, 0, { storeId: 'vi-ua-permissions/policy/prod' }), false);
  assert.equal(await verify(good, doc, 0, { actors: new Set(['owner-recovery']) }), false);
  // Keys: wrong key, unknown version.
  assert.equal(await verify(await signEnvelope({ document: doc, expected: 0, key: newTestKey() }), doc, 0), false);
  assert.equal(await verify(await signEnvelope({ document: doc, expected: 0, key: KEY, keyVersion: 2 }), doc, 0), false);
  // Freshness: [issuedAt − skew, expiresAt].
  const now = Date.now();
  assert.equal(await verify(await signEnvelope({ document: doc, expected: 0, key: KEY, issuedAt: now - 120_000, lifetimeMs: 60_000 }), doc, 0), false);
  assert.equal(await verify(await signEnvelope({ document: doc, expected: 0, key: KEY, issuedAt: now + CLOCK_SKEW_MS + 5_000 }), doc, 0), false);
  assert.equal(await verify(await signEnvelope({ document: doc, expected: 0, key: KEY, issuedAt: now + CLOCK_SKEW_MS - 5_000 }), doc, 0), true);
  // A MAC computed over other bytes (here: a missing line) does not verify.
  const forged = { ...good, mac: createHmac('sha256', Buffer.from(KEY, 'base64url')).update(signingInput(good).split('\n').slice(0, 10).join('\n')).digest('base64url') };
  assert.equal(await verify(forged, doc, 0), false);
  assert.equal(await verifyEnvelope(null, await context(doc, 0)), false);
});

test('[unit] parseWriteKeys: 1–2 base64url keys of ≥ 32 bytes, else null', () => {
  const k = newTestKey();
  assert.equal(parseWriteKeys(JSON.stringify({ 1: k })).get(1).length, 32);
  assert.deepEqual([...parseWriteKeys(JSON.stringify({ 1: k, 2: newTestKey() })).keys()], [1, 2]);
  for (const bad of [undefined, '', 'not json', '[]', 'null', '{}', JSON.stringify({ 1: k, 2: k, 3: k }), JSON.stringify({ 0: k }),
    JSON.stringify({ x: k }), JSON.stringify({ 1: 'short' }), JSON.stringify({ 1: `${k}==` }), JSON.stringify({ 1: 7 })]) {
    assert.equal(parseWriteKeys(bad), null, String(bad));
  }
});

// -------------------------------------------------------- permissionVersion

test('[unit] permissionVersion rule (D6): never down, up when effective permissions change', () => {
  const prev = policy(1);
  const high = new Map(Object.entries(prev.principals).map(([id, p]) => [id, p.permissionVersion]));
  const next = (mutate) => { const d = policy(2); mutate(d); return d; };

  assert.deepEqual(permissionVersionProblems(prev, policy(2), high), []);
  // A grant removed without a bump.
  const noGrant = next((d) => { d.grants = d.grants.filter((g) => g.grantId !== 'g-001'); });
  assert.deepEqual(permissionVersionProblems(prev, noGrant, high), [`permission_version_not_raised:${ALICE}`]);
  noGrant.principals[ALICE].permissionVersion = 4;
  assert.deepEqual(permissionVersionProblems(prev, noGrant, high), []);
  // A decrease is refused even with no change to the grants.
  assert.deepEqual(permissionVersionProblems(prev, next((d) => { d.principals[BOB].permissionVersion = 0; }), high), [`permission_version_decreased:${BOB}`]);
  // A role's actions, an app switched on: both change effective permissions.
  assert.ok(permissionVersionProblems(prev, next((d) => { d.applications.minecraft.roles.viewer = ['minecraft.server.status', 'minecraft.server.start']; }), high).includes(`permission_version_not_raised:${BOB}`));
  assert.deepEqual(permissionVersionProblems(prev, next((d) => { d.applications.sandbox.enabled = true; }), high), [`permission_version_not_raised:${ALICE}`]);
  // A renamed grantId alone is not a change.
  assert.deepEqual(permissionVersionProblems(prev, next((d) => { d.grants[0].grantId = 'g-101'; }), high), []);
  // A removed principal keeps its high-water mark: re-added lower is refused.
  const removed = next((d) => { delete d.principals[ERIN]; d.grants = d.grants.filter((g) => g.principalId !== ERIN); });
  assert.deepEqual(permissionVersionProblems(prev, removed, high), []);
  const back = next((d) => { d.policyVersion = 3; d.principals[ERIN].permissionVersion = 1; });
  assert.deepEqual(permissionVersionProblems(removed, back, high), [`permission_version_decreased:${ERIN}`]);
  back.principals[ERIN].permissionVersion = 6;
  assert.deepEqual(permissionVersionProblems(removed, back, high), []);
  // Never seen before: any starting value.
  assert.deepEqual(permissionVersionProblems(null, policy(1), new Map()), []);
});

// ------------------------------------------------------------------ adapter

test('[unit] createPermissionReader: exactly { policyVersion, document }, every fault is permissions_unavailable', async () => {
  assert.throws(() => createPermissionReader(undefined), /permission_reader_unconfigured/);
  assert.throws(() => createPermissionReader({}), /permission_reader_unconfigured/);
  const ok = createPermissionReader({ async snapshot() { return { policyVersion: 1, document: policy(1), digest: 'x', extra: true }; } });
  assert.deepEqual(Object.keys(await ok.snapshot()).sort(), ['document', 'policyVersion']);
  assert.equal(Object.keys(ok).join(), 'snapshot');
  for (const answer of [null, {}, { policyVersion: 0, document: policy(0) }, { policyVersion: '1', document: policy(1) }, { policyVersion: 2, document: policy(1) }, { policyVersion: 1, document: [] }]) {
    await assert.rejects(createPermissionReader({ async snapshot() { return answer; } }).snapshot(), { message: 'permissions_unavailable' }, JSON.stringify(answer));
  }
  await assert.rejects(createPermissionReader({ async snapshot() { throw new Error('secret detail'); } }).snapshot(), { message: 'permissions_unavailable' });
});

// --------------------------------------------------------------- boundaries

const listMjs = (dir) => fs.readdirSync(path.join(root, dir), { recursive: true, withFileTypes: true })
  .filter((d) => d.isFile() && d.name.endsWith('.mjs'))
  .map((d) => path.relative(root, path.join(d.parentPath, d.name)).replaceAll('\\', '/'));
const importsOf = (file) => [...fs.readFileSync(path.join(root, file), 'utf8').matchAll(/(?:^|\n)\s*(?:import|export)\b[^'"]*?from\s*['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1] ?? m[2]);

test('[unit] boundaries: ua/permissions imports only itself, UA-1 and cloudflare:workers; no deployed code imports it', () => {
  const own = listMjs('ua/permissions');
  assert.deepEqual(own.sort(), ['adapter.mjs', 'core.mjs', 'index.mjs', 'PermissionStore.mjs', 'schema.mjs', 'worker.mjs'].map((f) => `ua/permissions/${f}`).sort());
  for (const file of own) {
    for (const spec of importsOf(file)) {
      assert.ok(spec === 'cloudflare:workers' || spec === '../authz/index.mjs' || /^\.\/[A-Za-z]+\.mjs$/.test(spec), `${file} → ${spec}`);
    }
  }
  // Node-importable surface stays free of the runtime-only modules.
  for (const file of ['ua/permissions/index.mjs', 'ua/permissions/core.mjs', 'ua/permissions/adapter.mjs', 'ua/permissions/schema.mjs']) {
    assert.ok(!importsOf(file).includes('cloudflare:workers') && !importsOf(file).some((s) => /PermissionStore|worker/.test(s)), file);
  }
  for (const dir of ['worker', 'manager', 'site', 'scripts', 'ua/authz', 'ua/identity']) {
    for (const file of listMjs(dir)) assert.ok(!fs.readFileSync(path.join(root, file), 'utf8').includes('permissions/'), file);
  }
  // No production Wrangler config names the module or its classes.
  for (const file of fs.readdirSync(root).filter((f) => /^wrangler.*\.(jsonc?|toml)$/.test(f))) {
    assert.doesNotMatch(fs.readFileSync(path.join(root, file), 'utf8'), /ua\/permissions|UaPermissionStore|PermissionReader|PermissionWriter/, file);
  }
});

test('[unit] PermissionReader declares only snapshot() and shares no base with PermissionWriter', () => {
  const src = fs.readFileSync(path.join(root, 'ua/permissions/worker.mjs'), 'utf8');
  const body = (name) => src.match(new RegExp(`export class ${name} extends (\\w+) \\{([\\s\\S]*?)\\n\\}`));
  const reader = body('PermissionReader');
  const writer = body('PermissionWriter');
  assert.equal(reader[1], 'WorkerEntrypoint');
  assert.equal(writer[1], 'WorkerEntrypoint');
  assert.deepEqual([...reader[2].matchAll(/^ {2}(?:async |static |get |set )*#?(\w+)\s*\(/gm)].map((m) => m[1]), ['snapshot']);
  assert.deepEqual([...writer[2].matchAll(/^ {2}(?:async |static |get |set )*#?(\w+)\s*\(/gm)].map((m) => m[1]), ['replace', 'currentVersion', 'getVersion', 'listVersions']);
  // Only classes are exported: a module-level constant would not be an entrypoint, but keep the surface obvious.
  assert.deepEqual([...src.matchAll(/^export (?:const|let|function|async function) (\w+)/gm)].map((m) => m[1]), []);
});
