// UA-2b-G0 — named WorkerEntrypoint isolation, [local-workerd]: the local
// Wrangler runtime (Miniflare / workerd) through Wrangler's test harness. No
// Cloudflare account, login, remote binding or deploy is involved; this is
// not a Cloudflare check.
//
// Feasibility proof for the UA-2b DESIGN R1 placement, NOT the PermissionStore:
// tests/fixtures/ua-g0/ holds a Permission Worker with fake in-memory state,
// a Gateway caller bound to PermissionReader, an Admin caller bound to
// PermissionWriter, and deliberately misconfigured callers. Every RPC attempt
// runs inside a caller Worker against its real service binding, so nothing
// here relies on TypeScript types or a JS wrapper.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Local-only run: no usage metrics leave this machine.
process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE = 'tests/fixtures/ua-g0';
const config = (name) => `${FIXTURE}/${name}.wrangler.jsonc`;
const PERMISSION_SERVICE = 'ua-g0-permissions';
const READER = 'PermissionReader';

const GATEWAY = 'ua-g0-gateway';
const ADMIN = 'ua-g0-admin';
const BAD_WRITER = 'ua-g0-bad-writer';
const BAD_LEAKY = 'ua-g0-bad-leaky';
const BAD_DEFAULT = 'ua-g0-bad-default';
const BAD_UNBOUND = 'ua-g0-bad-unbound';
const BAD_DO = 'ua-g0-bad-do';

const NOT_IMPLEMENTED = /The RPC receiver does not implement the method/;
const RESERVED = /is a reserved method and cannot be called over RPC/;
const NO_FETCH = /does not export a fetch\(\) function/;

// Fake documents only: three keys, no grants, no principals.
const fakeDoc = (v) => ({ fake: true, label: `fake-policy-v${v}`, policyVersion: v });

let server;

before(async () => {
  const workers = ['permission', 'gateway', 'admin', 'bad-gateway-writer', 'bad-gateway-leaky', 'bad-gateway-default', 'bad-gateway-unbound', 'bad-gateway-do'];
  server = createTestHarness({ root, workers: workers.map((n) => ({ configPath: config(n) })) });
  await server.listen();
});

after(async () => {
  await server?.close();
});

async function post(worker, pathname, body = {}) {
  const res = await server.getWorker(worker).fetch(`http://test.local${pathname}`, { method: 'POST', body: JSON.stringify(body) });
  return res.json();
}
const call = (worker, method, args = []) => post(worker, '/call', { method, args });
const getProp = (worker, prop) => post(worker, '/get', { prop });
const directCall = (worker, method, args = []) => post(worker, '/do-call', { method, args });
const envOf = async (worker) => (await post(worker, '/env')).value;

// The state as the correct Admin caller sees it.
const currentVersion = async () => (await call(ADMIN, 'currentVersion')).value;

// ------------------------------------------------------------ safety checks
// Both checks are what a UA-2c Gateway test would run; here they must pass on
// the correct topology and FLAG every misconfigured one.

function readJsonc(file) {
  const text = fs.readFileSync(path.join(root, file), 'utf8');
  return JSON.parse(text.split('\n').filter((line) => !line.trimStart().startsWith('//')).join('\n'));
}

// Static: a Gateway config may hold exactly one Permission Worker binding,
// to the PermissionReader entrypoint, and no Durable Object binding at all.
function staticViolations(file) {
  const c = readJsonc(file);
  const out = [];
  for (const b of c.durable_objects?.bindings ?? []) out.push(`holds_do_binding:${b.name}`);
  const toPermissions = (c.services ?? []).filter((s) => s.service === PERMISSION_SERVICE);
  for (const s of toPermissions) if (s.entrypoint !== READER) out.push(`wrong_entrypoint:${s.entrypoint ?? 'default'}`);
  if (!toPermissions.some((s) => s.entrypoint === READER)) out.push('reader_binding_missing');
  return out;
}

// Names that must NOT be reachable through a Gateway's binding. replace() is
// sent with the CURRENT version and a valid next document, so if it is
// reachable it really writes, and the state check below sees it.
const FORBIDDEN = ['replace', 'currentVersion', 'getVersion', 'listVersions', 'idFromName', 'get', 'getByName', 'PermissionWriter', 'STATE', 'env', 'ctx', 'scheduled'];
const argsFor = (method, v) => ({ replace: [fakeDoc(v + 1), v], getVersion: [1], idFromName: ['policy'], get: ['policy'], getByName: ['policy'] })[method] ?? [];

// Runtime: probes the live binding from inside the caller Worker.
async function runtimeViolations(worker) {
  const out = [];
  const before = await currentVersion();
  const env = await envOf(worker);
  if (JSON.stringify(env.bindings) !== JSON.stringify(['PERMISSIONS'])) out.push(`bindings:${env.bindings.join('+') || 'none'}`);
  const snap = await call(worker, 'snapshot');
  if (snap.error !== undefined) out.push('snapshot_unavailable');
  else {
    const s = snap.value;
    const exact = s && Object.keys(s).sort().join() === 'document,policyVersion' && s.document?.policyVersion === s.policyVersion;
    if (!exact) out.push('snapshot_shape');
  }
  for (const method of FORBIDDEN) {
    const v = await currentVersion();
    const r = await call(worker, method, argsFor(method, v));
    if (!(r.error !== undefined && (NOT_IMPLEMENTED.test(r.error) || r.error === 'binding_missing'))) out.push(`reachable:${method}`);
  }
  const f = await call(worker, 'fetch', ['http://internal.test/']);
  if (f.error === undefined) out.push('http_surface');
  if ((await directCall(worker, 'currentVersion')).error !== 'binding_missing') out.push('direct_do_stub');
  if ((await currentVersion()) !== before) out.push('state_changed');
  return out;
}

// ------------------------------------------------------------------- tests

test('[local-workerd] G0 topology: each caller holds exactly one binding, and no caller holds the DO', async () => {
  for (const worker of [GATEWAY, ADMIN]) {
    const env = await envOf(worker);
    assert.deepEqual(env.bindings, ['PERMISSIONS'], worker);
    // ctx.exports names only the caller's own module, never the Permission Worker's entrypoints.
    assert.ok(!env.exports.includes(READER) && !env.exports.includes('PermissionWriter'), env.exports.join());
    assert.equal((await directCall(worker, 'currentVersion')).error, 'binding_missing');
  }
  assert.deepEqual(staticViolations(config('gateway')), []);
  // The Permission Worker's default export is not an HTTP mutation endpoint.
  for (const method of ['GET', 'POST', 'PUT']) {
    const res = await server.getWorker(PERMISSION_SERVICE).fetch('http://test.local/replace', { method, body: method === 'GET' ? undefined : '{}' });
    assert.equal(res.status, 404, method);
  }
});

test('[local-workerd] G0 reader: snapshot() is the only reachable method, and the safety check passes', async () => {
  const before = await currentVersion();
  const snap = await call(GATEWAY, 'snapshot');
  assert.deepEqual(Object.keys(snap.value).sort(), ['document', 'policyVersion']);
  assert.equal(snap.value.policyVersion, before);
  assert.equal(snap.value.document.fake, true);
  // The snapshot is plain data: no stub, function or handle crosses back.
  assert.equal(snap.nonJson, undefined);
  assert.deepEqual(await runtimeViolations(GATEWAY), []);
  assert.equal(await currentVersion(), before);
});

test('[local-workerd] G0 reader cannot call replace, getVersion, writer-only methods or a DO stub', async () => {
  const before = await currentVersion();
  const attempts = {
    replace: [fakeDoc(before + 1), before],
    getVersion: [1],
    currentVersion: [],
    listVersions: [],
    PermissionWriter: [],
    idFromName: ['policy'],
    get: ['policy'],
    getByName: ['policy'],
    STATE: [],
  };
  for (const [method, args] of Object.entries(attempts)) {
    const r = await call(GATEWAY, method, args);
    assert.match(r.error ?? '', NOT_IMPLEMENTED, method);
  }
  // Instance fields and the entrypoint's env are not RPC properties either.
  for (const prop of ['env', 'ctx', 'STATE']) assert.match((await getProp(GATEWAY, prop)).error ?? '', NOT_IMPLEMENTED, prop);
  assert.equal(await currentVersion(), before, 'no state change');
  assert.equal((await call(ADMIN, 'getVersion', [before + 1])).value, null, 'no version was written');
});

test('[local-workerd] G0 inherited and reserved names do not reach the entrypoint', async () => {
  const before = await currentVersion();
  assert.match((await call(GATEWAY, 'dup')).error, RESERVED);
  assert.match((await call(GATEWAY, 'alarm')).error, RESERVED);
  assert.match((await call(GATEWAY, 'fetch', ['http://internal.test/'])).error, NO_FETCH);
  assert.match((await call(GATEWAY, 'scheduled')).error, NOT_IMPLEMENTED);
  // The stub is not thenable, so awaiting it cannot trigger a call.
  assert.equal((await call(GATEWAY, 'then')).error, 'not_callable:undefined');
  // Object.prototype names are answered by the local Fetcher object, not by
  // PermissionReader: no policy data, no remote call.
  assert.match((await call(GATEWAY, 'constructor')).error, /Illegal constructor/);
  assert.equal((await call(GATEWAY, 'toString')).value, '[object Fetcher]');
  assert.deepEqual((await call(GATEWAY, 'valueOf')).value, {});
  assert.equal((await call(GATEWAY, 'hasOwnProperty', ['replace'])).value, false);
  assert.equal(await currentVersion(), before);
});

test('[local-workerd] G0 writer mutates the fake state; the reader sees it; CAS still holds', async () => {
  const v = await currentVersion();
  const ok = await call(ADMIN, 'replace', [fakeDoc(v + 1), v]);
  assert.deepEqual(ok.value, { ok: true, policyVersion: v + 1 });
  const seen = await call(GATEWAY, 'snapshot');
  assert.equal(seen.value.policyVersion, v + 1);
  assert.equal(seen.value.document.label, `fake-policy-v${v + 1}`);
  // A stale base or a malformed document writes nothing.
  assert.equal((await call(ADMIN, 'replace', [fakeDoc(v + 1), v])).value.reason, 'version_conflict');
  assert.equal((await call(ADMIN, 'replace', [{ ...fakeDoc(v + 2), grants: [] }, v + 1])).value.reason, 'invalid_policy');
  assert.equal(await currentVersion(), v + 1);
  // The writer entrypoint has no snapshot(): each side reaches only its own class.
  assert.match((await call(ADMIN, 'snapshot')).error, NOT_IMPLEMENTED);
  assert.deepEqual((await call(ADMIN, 'getVersion', [v])).value, fakeDoc(v));
});

test('[local-workerd] G0 wrong entrypoint cannot escalate: Writer exposed to a Gateway is detected', async () => {
  // Static check flags the config before anything runs.
  assert.deepEqual(staticViolations(config('bad-gateway-writer')), ['wrong_entrypoint:PermissionWriter', 'reader_binding_missing']);
  // Runtime check flags the live binding: replace() really wrote, which is the point.
  const before = await currentVersion();
  const found = await runtimeViolations(BAD_WRITER);
  assert.ok(found.includes('reachable:replace'), found.join());
  assert.ok(found.includes('reachable:getVersion') && found.includes('reachable:currentVersion'), found.join());
  assert.ok(found.includes('state_changed'), found.join());
  assert.ok(found.includes('snapshot_unavailable'), found.join());
  assert.equal(await currentVersion(), before + 1, 'the misconfigured Gateway did write');
});

test('[local-workerd] G0 an inherited write method leaks: a working reader is not proof', async () => {
  // LeakyReader answers snapshot() correctly AND inherits replace().
  assert.deepEqual(staticViolations(config('bad-gateway-leaky')), ['wrong_entrypoint:LeakyReader', 'reader_binding_missing']);
  const found = await runtimeViolations(BAD_LEAKY);
  assert.ok(!found.includes('snapshot_unavailable'), 'snapshot works');
  assert.ok(found.includes('reachable:replace') && found.includes('state_changed'), found.join());
});

test('[local-workerd] G0 default entrypoint: a binding without "entrypoint" reaches only the 404 fetch', async () => {
  assert.deepEqual(staticViolations(config('bad-gateway-default')), ['wrong_entrypoint:default', 'reader_binding_missing']);
  const before = await currentVersion();
  const found = await runtimeViolations(BAD_DEFAULT);
  assert.deepEqual(found, ['snapshot_unavailable', 'http_surface']);
  assert.equal((await call(BAD_DEFAULT, 'fetch', ['http://internal.test/replace'])).value.status, 404);
  assert.equal(await currentVersion(), before, 'nothing written through the default export');
});

test('[local-workerd] G0 missing binding fails closed', async () => {
  assert.deepEqual(staticViolations(config('bad-gateway-unbound')), ['reader_binding_missing']);
  const before = await currentVersion();
  for (const method of ['snapshot', 'replace']) assert.equal((await call(BAD_UNBOUND, method, argsFor(method, before))).error, 'binding_missing');
  const found = await runtimeViolations(BAD_UNBOUND);
  assert.ok(found.includes('snapshot_unavailable') && found.includes('bindings:none'), found.join());
  assert.ok(!found.some((v) => v.startsWith('reachable:')), found.join());
  assert.equal(await currentVersion(), before);
});

test('[local-workerd] G0 a Gateway holding the DO binding gets a direct stub, and both checks flag it', async () => {
  assert.deepEqual(staticViolations(config('bad-gateway-do')), ['holds_do_binding:STATE_DIRECT', 'reader_binding_missing']);
  const found = await runtimeViolations(BAD_DO);
  assert.ok(found.includes('direct_do_stub') && found.includes('bindings:STATE_DIRECT'), found.join());
  // Why it matters: the stub exposes every public DO method, replace() included.
  const v = await currentVersion();
  assert.deepEqual((await directCall(BAD_DO, 'replace', [fakeDoc(v + 1), v])).value, { ok: true, policyVersion: v + 1 });
});

test('[local-workerd] G0 unknown entrypoint name: workerd refuses to start', async () => {
  const bad = createTestHarness({ root, workers: [{ configPath: config('permission') }, { configPath: config('bad-gateway-unknown') }] });
  try {
    await assert.rejects(bad.listen(), /has no such named entrypoint/);
  } finally {
    await bad.close().catch(() => {});
  }
  assert.deepEqual(staticViolations(config('bad-gateway-unknown')), ['wrong_entrypoint:PermissionAdmin', 'reader_binding_missing']);
});

test('[unit] G0 fixture stays isolated: local-only configs, fake data, no project imports', () => {
  const dir = path.join(root, FIXTURE);
  // .wrangler/ is the harness's own local state (git-ignored), not fixture source.
  const files = fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name);
  assert.equal(files.length, 11);
  for (const file of files) {
    const text = fs.readFileSync(path.join(dir, file), 'utf8');
    if (file.endsWith('.jsonc')) {
      const c = readJsonc(`${FIXTURE}/${file}`);
      assert.equal(c.workers_dev, false, file);
      for (const key of ['routes', 'route', 'account_id', 'vars', 'kv_namespaces', 'd1_databases', 'r2_buckets']) assert.equal(c[key], undefined, `${file}: ${key}`);
      assert.ok(!/"remote"\s*:\s*true/.test(text), file);
      assert.ok(c.name.startsWith('ua-g0-'), file);
    } else {
      // Imports only the Workers runtime: nothing from ua/, worker/ or production code.
      const imports = [...text.matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]);
      assert.ok(imports.every((m) => m === 'cloudflare:workers'), `${file}: ${imports.join()}`);
    }
  }
});
