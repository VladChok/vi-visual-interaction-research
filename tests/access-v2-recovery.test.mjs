// P2.4-B4 (M-04) — recoverable user creation across AccessRegistry and
// AccessUser, without a cross-object transaction. Runs in Wrangler's LOCAL
// runtime (createTestHarness: gateway + Admin Worker share the Durable
// Objects). Failures are injected by calling the real Admin Worker handler
// with the real DO bindings wrapped in a proxy that throws before or after a
// chosen call — so every case below leaves REAL, persisted partial state that
// the real recovery endpoints must then handle. Only temporary test users.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleAdminRequest } from '../worker/admin/handler.mjs';
import { createManagerHandler } from '../manager/handler.mjs';
import { createRemoteAdminStore } from '../manager/remoteStore.mjs';

process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ATLAS = 'https://atlas.test';
const ADMIN = 'http://127.0.0.1';
// Unique, throwaway, test-only secrets for this run.
const ADMIN_TOKEN = randomBytes(32).toString('base64url');
const ROUTING_SECRET = randomBytes(32).toString('base64url');
const SESSION = '__Host-vi2_session';
const DEVICE = '__Host-vi2_device';

let server;
let gateway;
let admin;
let adminEnv;
let atlasSample;
const seenSecrets = new Set([ADMIN_TOKEN, ROUTING_SECRET]);

before(async () => {
  server = createTestHarness({
    root,
    workers: [
      { configPath: 'wrangler.v2.jsonc', secrets: { ROUTING_SECRET } },
      { configPath: 'wrangler.admin.jsonc', vars: { ADMIN_AUTH_MODE: 'dev-token' }, secrets: { ADMIN_DEV_TOKEN: ADMIN_TOKEN } },
    ],
  });
  await server.listen();
  gateway = server.getWorker();
  admin = server.getWorker('vi-atlas-access-admin');
  adminEnv = await admin.getEnv();
  const css = fs.readFileSync(path.join(root, '.site-dist', 'style.css'), 'utf8');
  atlasSample = css.slice(Math.floor(css.length / 2), Math.floor(css.length / 2) + 60);
});

after(async () => {
  await server?.close();
});

// ---- helpers ---------------------------------------------------------------

const newRequestId = () => 'req-' + randomBytes(12).toString('base64url');
const newLabel = () => 'b4-test-' + randomBytes(4).toString('hex');

function assertNoSecrets(text) {
  for (const secret of seenSecrets) assert.ok(!text.includes(secret), 'a secret leaked');
  assert.doesNotMatch(text, /\b[0-9a-f]{64}\b/, 'a digest leaked');
  assert.doesNotMatch(text, /vi2s\.[A-Za-z0-9_-]{22}\./, 'a session token leaked');
  assert.doesNotMatch(text, /"(activeSessionId|sessionId|deviceId|digest)"\s*:/, 'an internal id or digest field leaked');
}

async function parse(res) {
  const text = await res.text();
  assertNoSecrets(text);
  const body = text ? JSON.parse(text) : null;
  if (body?.rawKey) seenSecrets.add(body.rawKey); // from now on it must never appear again
  return { status: res.status, body };
}

// The real Admin Worker, reached like the Manager reaches it.
function adminCall(p, { method = 'GET', body } = {}) {
  return admin.fetch(ADMIN + p, {
    method,
    headers: { authorization: 'Bearer ' + ADMIN_TOKEN, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  }).then(parse);
}

// The same handler code, but with DO stubs that fail on cue:
// faults = { 'registry.reserve': 'after', 'user.init': 'before', ... }.
const INJECTED = new Error('injected fault');
function faultyEnv(faults) {
  const wrap = (namespace, prefix) => ({
    idFromName: (name) => namespace.idFromName(name),
    get: (id) => {
      const stub = namespace.get(id);
      return new Proxy({}, {
        get(_, method) {
          if (typeof method !== 'string' || method === 'then') return undefined;
          return async (...args) => {
            const when = faults[`${prefix}.${method}`];
            if (when === 'before') throw INJECTED;
            const result = await stub[method](...args);
            if (when === 'after') throw INJECTED;
            return result;
          };
        },
      });
    },
  });
  return {
    ADMIN_AUTH_MODE: 'dev-token',
    ADMIN_DEV_TOKEN: ADMIN_TOKEN,
    ACCESS_REGISTRY: wrap(adminEnv.ACCESS_REGISTRY, 'registry'),
    ACCESS_USER: wrap(adminEnv.ACCESS_USER, 'user'),
  };
}

function faultyCall(faults, p, { method = 'GET', body } = {}) {
  return handleAdminRequest(new Request(ADMIN + p, {
    method,
    headers: { authorization: 'Bearer ' + ADMIN_TOKEN, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  }), faultyEnv(faults)).then(parse);
}

async function liveKeyCount(userId) {
  const sql = await gateway.getDurableObjectStorage('ACCESS_USER', { name: 'user:' + userId });
  return (await sql.exec("SELECT COUNT(*) AS n FROM key WHERE status IN ('unused', 'claimed')"))[0].n;
}

async function registryRows() {
  const sql = await admin.getDurableObjectStorage('ACCESS_REGISTRY', { name: 'registry' });
  return { users: await sql.exec('SELECT * FROM users'), audit: await sql.exec('SELECT * FROM audit') };
}

async function pendingByLabel(label) {
  const { body } = await adminCall('/admin/recovery');
  return body.pendingUsers.find(p => p.label === label);
}

async function login(rawKey, deviceCookie) {
  const res = await server.fetch(ATLAS + '/auth/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: ATLAS, 'content-type': 'application/json', ...(deviceCookie ? { cookie: deviceCookie } : {}) },
    body: JSON.stringify({ key: rawKey }),
  });
  const cookies = {};
  for (const line of res.headers.getSetCookie()) {
    const pair = line.split(';')[0];
    cookies[pair.slice(0, pair.indexOf('='))] = pair.slice(pair.indexOf('=') + 1);
  }
  for (const value of Object.values(cookies)) if (value) seenSecrets.add(value);
  return {
    status: res.status,
    cookie: cookies[SESSION] ? `${SESSION}=${cookies[SESSION]}; ${DEVICE}=${cookies[DEVICE]}` : null,
    device: cookies[DEVICE] ? `${DEVICE}=${cookies[DEVICE]}` : null,
  };
}

async function atlasOpen(cookie) {
  const res = await server.fetch(ATLAS + '/style.css', { redirect: 'manual', headers: { accept: 'text/html', ...(cookie ? { cookie } : {}) } });
  const body = await res.text();
  return res.status === 200 && body.includes(atlasSample);
}

// ---- failure injection: the four broken-creation cases ----------------------

test('1, 6, 13, 14, 15. case A — failure after registry reserve: pending + no access; same requestId completes; normal login and revoke afterwards', async () => {
  const requestId = newRequestId();
  const label = newLabel();
  const failed = await faultyCall({ 'registry.reserve': 'after' }, '/admin/users', { method: 'POST', body: { label, requestId } });
  assert.equal(failed.status, 503);
  assert.ok(!('rawKey' in failed.body));

  const pending = await pendingByLabel(label);
  assert.equal(pending.accessUser, 'not_initialized');
  assert.equal(pending.recovery, 'complete');

  // 13: the registry entry alone grants nothing.
  assert.equal((await login(`vi2.${pending.userId}.${'A'.repeat(22)}.${'B'.repeat(43)}`)).status, 401);

  // 6: retrying the same requestId finishes the same user.
  const retry = await adminCall('/admin/users', { method: 'POST', body: { label, requestId } });
  assert.equal(retry.status, 201);
  assert.equal(retry.body.user.userId, pending.userId);
  assert.equal(retry.body.registryState, 'ready');
  assert.equal(await liveKeyCount(pending.userId), 1);

  // 14 + 15: normal login, then revoke works as usual.
  const session = await login(retry.body.rawKey);
  assert.equal(session.status, 302);
  assert.ok(await atlasOpen(session.cookie));
  assert.equal((await adminCall(`/admin/users/${pending.userId}/revoke-session`, { method: 'POST', body: {} })).status, 200);
  assert.ok(!(await atlasOpen(session.cookie)));
  assert.equal((await adminCall(`/admin/users/${pending.userId}/revoke-key`, { method: 'POST', body: {} })).status, 200);
  assert.equal((await login(retry.body.rawKey, session.device)).status, 401);
});

test('2, 9, 10, 11. case B — failure after AccessUser init (raw key lost): no second key on retry, reconcile is idempotent, replacement only explicit', async () => {
  const requestId = newRequestId();
  const label = newLabel();
  const failed = await faultyCall({ 'user.init': 'after' }, '/admin/users', { method: 'POST', body: { label, requestId } });
  assert.equal(failed.status, 503);
  assert.equal(failed.body.error, 'creation_incomplete');
  assert.equal(failed.body.recovery, 'retry_same_request_id');
  const userId = failed.body.userId;

  const pending = await pendingByLabel(label);
  assert.equal(pending.accessUser, 'initialized');
  assert.equal(pending.keyStatus, 'unused');
  assert.match(pending.recovery, /replace_key/);

  const retry = await adminCall('/admin/users', { method: 'POST', body: { label, requestId } });
  assert.equal(retry.status, 409);
  assert.deepEqual(retry.body, { error: 'already_created', userId, recovery: 'replace_key_required' });
  assert.equal(await liveKeyCount(userId), 1, 'no second active key');

  // 9: reconcile twice — the second run changes nothing.
  const first = await adminCall('/admin/recovery/reconcile', { method: 'POST', body: {} });
  const second = await adminCall('/admin/recovery/reconcile', { method: 'POST', body: {} });
  assert.ok(!first.body.readied.includes(userId), 'the 409 retry already confirmed it ready');
  assert.ok(!second.body.readied.includes(userId));
  assert.equal(second.body.auditsMarkedUnconfirmed, 0);
  assert.equal(await pendingByLabel(label), undefined);
  assert.equal(await liveKeyCount(userId), 1, 'reconcile never mints a key');

  // 10: the lost key is replaced only by an explicit OWNER replace-key.
  const replaced = await adminCall(`/admin/users/${userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1 } });
  assert.equal(replaced.status, 200);
  assert.equal(await liveKeyCount(userId), 1);
  assert.equal((await login(replaced.body.rawKey)).status, 302);
});

test('3. case B via registry — completeReady fails before/after commit: the raw key is still delivered, reconcile finishes', async () => {
  for (const when of ['before', 'after']) {
    const label = newLabel();
    const created = await faultyCall({ 'registry.completeReady': when }, '/admin/users', { method: 'POST', body: { label, requestId: newRequestId() } });
    assert.equal(created.status, 201, 'the only copy of the raw key is never withheld');
    assert.equal(created.body.registryState, 'unconfirmed');
    assert.equal(created.body.recovery, 'reconcile_required');
    const userId = created.body.user.userId;
    assert.equal(Boolean(await pendingByLabel(label)), when === 'before');

    // Registry state never gates authorization: the delivered key works even while pending.
    assert.equal((await login(created.body.rawKey)).status, 302);

    const reconciled = await adminCall('/admin/recovery/reconcile', { method: 'POST', body: {} });
    assert.equal(reconciled.body.readied.includes(userId), when === 'before');
    assert.equal(await pendingByLabel(label), undefined);
    assert.equal(await liveKeyCount(userId), 1);
  }
});

test('4. audit failures: no audit row → the operation does not run; audit close fails → success reported as audit "unconfirmed" and classified by reconcile', async () => {
  const label = newLabel();
  const created = await adminCall('/admin/users', { method: 'POST', body: { label } });
  const userId = created.body.user.userId;
  const creationAudit = (await registryRows()).audit.filter(a => a.user_id === userId);
  assert.deepEqual(creationAudit.map(a => a.outcome), ['ok'], 'creation audit is closed atomically with ready');
  const session = await login(created.body.rawKey);

  const notStarted = await faultyCall({ 'registry.beginAudit': 'before' }, `/admin/users/${userId}/revoke-session`, { method: 'POST', body: {} });
  assert.equal(notStarted.status, 503);
  assert.equal(notStarted.body.error, 'audit_unavailable');
  assert.ok(await atlasOpen(session.cookie), 'an unaudited revoke did not run');

  const unconfirmed = await faultyCall({ 'registry.finishAudit': 'before' }, `/admin/users/${userId}/revoke-session`, { method: 'POST', body: {} });
  assert.equal(unconfirmed.status, 200);
  assert.deepEqual(unconfirmed.body, { ok: true, audit: 'unconfirmed' });
  assert.ok(!(await atlasOpen(session.cookie)), 'the revoke itself took effect immediately');

  const inspect = await adminCall('/admin/recovery');
  assert.ok(inspect.body.unfinishedAudits.some(a => a.userId === userId && a.action === 'revoke-session'));
  const reconciled = await adminCall('/admin/recovery/reconcile', { method: 'POST', body: {} });
  assert.ok(reconciled.body.auditsMarkedUnconfirmed >= 1);
  const outcomes = (await registryRows()).audit.filter(a => a.user_id === userId).map(a => a.outcome);
  assert.ok(outcomes.includes('unconfirmed'));
  assert.ok(!outcomes.includes('started'));
});

test('5. operation succeeded but the response was lost: the same requestId answers already_created, never a second key or the old raw key', async () => {
  const requestId = newRequestId();
  const label = newLabel();
  const lost = await adminCall('/admin/users', { method: 'POST', body: { label, requestId } }); // response "never arrives"
  const userId = lost.body.user.userId;

  const retry = await adminCall('/admin/users', { method: 'POST', body: { label, requestId } });
  assert.equal(retry.status, 409);
  assert.deepEqual(retry.body, { error: 'already_created', userId, recovery: 'replace_key_required' });
  assert.equal(await liveKeyCount(userId), 1);
  assert.equal((await registryRows()).users.filter(u => u.label === label).length, 1);
});

test('7. a different requestId is a different creation (documented): a second, separate user', async () => {
  const label = newLabel();
  const a = await adminCall('/admin/users', { method: 'POST', body: { label, requestId: newRequestId() } });
  const b = await adminCall('/admin/users', { method: 'POST', body: { label, requestId: newRequestId() } });
  assert.equal(a.status, 201);
  assert.equal(b.status, 201);
  assert.notEqual(a.body.user.userId, b.body.user.userId);
});

test('8, 11. concurrent recovery: five parallel completes mint exactly one key; parallel reconciles are harmless', async () => {
  const label = newLabel();
  await faultyCall({ 'registry.reserve': 'after' }, '/admin/users', { method: 'POST', body: { label, requestId: newRequestId() } });
  const { userId } = await pendingByLabel(label);

  const results = await Promise.all(Array.from({ length: 5 }, () => adminCall(`/admin/recovery/${userId}/complete`, { method: 'POST', body: {} })));
  const withKey = results.filter(r => r.status === 201);
  assert.equal(withKey.length, 1, 'exactly one raw key');
  for (const r of results.filter(r => r.status !== 201)) {
    assert.equal(r.status, 409);
    assert.ok(['already_created', 'already_ready'].includes(r.body.error));
    assert.ok(!('rawKey' in r.body));
  }
  assert.equal(await liveKeyCount(userId), 1);
  assert.equal((await login(withKey[0].body.rawKey)).status, 302);

  const reconciles = await Promise.all(Array.from({ length: 5 }, () => adminCall('/admin/recovery/reconcile', { method: 'POST', body: {} })));
  for (const r of reconciles) assert.equal(r.status, 200);
  assert.equal(await liveKeyCount(userId), 1);
  assert.equal((await adminCall(`/admin/recovery/${userId}/complete`, { method: 'POST', body: {} })).body.error, 'already_ready');
});

// ---- the OWNER, through the Manager ----------------------------------------

test('12. Manager (DO mode): pending users are visible, a lost create response is retried with the same requestId, completion shows the key once', async () => {
  const ownerToken = randomBytes(24).toString('base64url');
  seenSecrets.add(ownerToken);
  let dropNextCreateResponse = true;
  const store = createRemoteAdminStore({
    baseUrl: ADMIN,
    token: ADMIN_TOKEN,
    fetchImpl: async (url, init) => {
      const res = await admin.fetch(url, init);
      if (init.method === 'POST' && new URL(url).pathname === '/admin/users' && dropNextCreateResponse) {
        dropNextCreateResponse = false;
        throw new TypeError('network: response lost'); // the user WAS created
      }
      return res;
    },
  });
  const manager = createManagerHandler({ store, ownerToken, origin: 'http://127.0.0.1:4176', host: '127.0.0.1:4176' });
  const call = (p, method = 'GET', body) => manager(new Request('http://127.0.0.1:4176' + p, {
    method,
    headers: {
      host: '127.0.0.1:4176', 'x-owner-token': ownerToken,
      ...(method === 'GET' ? {} : { origin: 'http://127.0.0.1:4176', 'content-type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })).then(parse);

  // Lost response → retried with the SAME requestId → explicit 409, one user only.
  const label = newLabel();
  const created = await call('/api/users', 'POST', { label });
  assert.equal(created.status, 409);
  assert.equal(created.body.error, 'already_created');
  assert.equal(created.body.recovery, 'replace_key_required');
  assert.equal((await registryRows()).users.filter(u => u.label === label).length, 1, 'no duplicate user');

  // A pending (never initialised) user is visible and completable from the Manager.
  const pendingLabel = newLabel();
  await faultyCall({ 'registry.reserve': 'after' }, '/admin/users', { method: 'POST', body: { label: pendingLabel, requestId: newRequestId() } });
  const recovery = await call('/api/recovery');
  const row = recovery.body.pendingUsers.find(p => p.label === pendingLabel);
  assert.equal(row.accessUser, 'not_initialized');
  const state = await call('/api/state');
  assert.equal(state.body.users.find(u => u.user.userId === row.userId).registryState, 'pending');

  const completed = await call(`/api/recovery/${row.userId}/complete`, 'POST', {});
  assert.equal(completed.status, 200);
  assert.match(completed.body.rawKey, /^vi2\./);
  const again = await call(`/api/recovery/${row.userId}/complete`, 'POST', {});
  assert.equal(again.status, 409);
  assert.ok(!('rawKey' in again.body));
  assert.equal((await call('/api/recovery/reconcile', 'POST', {})).status, 200);
  assert.equal((await login(completed.body.rawKey)).status, 302);
});

// ---- B4-F01: the original key TTL policy survives recovery ------------------

async function keyExpiry(userId) {
  const state = (await adminCall('/admin/users/' + userId)).body;
  const live = state.keys.find(k => k.status === 'unused' || k.status === 'claimed');
  return live.expiresAt === null ? null : Date.parse(live.expiresAt);
}

test('F01-1, F01-6. a TTL-limited create that fails keeps its TTL through recovery — never longer than the original deadline; login and revoke work', async () => {
  // Via recovery-complete.
  const label = newLabel();
  const before = Date.now();
  await faultyCall({ 'registry.reserve': 'after' }, '/admin/users', { method: 'POST', body: { label, requestId: newRequestId(), keyTtlSeconds: 3600 } });
  const pending = await pendingByLabel(label);
  assert.equal(pending.keyPolicy, 'ttl');
  const deadline = Date.parse(pending.keyDeadline);
  assert.ok(deadline >= before + 3600_000 && deadline <= Date.now() + 3600_000);

  const completed = await adminCall(`/admin/recovery/${pending.userId}/complete`, { method: 'POST', body: {} });
  assert.equal(completed.status, 201);
  const expiry = await keyExpiry(pending.userId);
  assert.ok(expiry !== null, 'a limited key must not come back unlimited');
  assert.ok(expiry <= deadline, 'recovery must not extend the original deadline');
  assert.equal(expiry, deadline, 'recovery uses the exact original deadline');

  const session = await login(completed.body.rawKey);
  assert.equal(session.status, 302);
  assert.ok(await atlasOpen(session.cookie));
  assert.equal((await adminCall(`/admin/users/${pending.userId}/revoke-session`, { method: 'POST', body: {} })).status, 200);
  assert.ok(!(await atlasOpen(session.cookie)));

  // Via a same-requestId retry that omits (or changes) the TTL: the first request's policy wins.
  const retryLabel = newLabel();
  const requestId = newRequestId();
  await faultyCall({ 'registry.reserve': 'after' }, '/admin/users', { method: 'POST', body: { label: retryLabel, requestId, keyTtlSeconds: 600 } });
  const retried = await adminCall('/admin/users', { method: 'POST', body: { label: retryLabel, requestId } });
  assert.equal(retried.status, 201);
  const retriedExpiry = await keyExpiry(retried.body.user.userId);
  assert.ok(retriedExpiry !== null && retriedExpiry <= Date.now() + 600_000);
});

test('F01-1b. once the original deadline has passed, recovery mints no key at all', async () => {
  const label = newLabel();
  await faultyCall({ 'registry.reserve': 'after' }, '/admin/users', { method: 'POST', body: { label, requestId: newRequestId(), keyTtlSeconds: 1 } });
  const { userId } = await pendingByLabel(label);
  await new Promise(resolve => setTimeout(resolve, 1500));
  const late = await adminCall(`/admin/recovery/${userId}/complete`, { method: 'POST', body: {} });
  assert.equal(late.status, 409);
  assert.equal(late.body.error, 'key_ttl_elapsed');
  assert.ok(!('rawKey' in late.body));
  assert.equal((await pendingByLabel(label)).accessUser, 'not_initialized');
});

test('F01-2. a create without TTL keeps its explicit no-expiry policy through recovery; a malformed TTL is rejected, not treated as "no expiry"', async () => {
  const label = newLabel();
  await faultyCall({ 'registry.reserve': 'after' }, '/admin/users', { method: 'POST', body: { label, requestId: newRequestId() } });
  const pending = await pendingByLabel(label);
  assert.equal(pending.keyPolicy, 'none');
  assert.equal(pending.keyDeadline, null);
  const completed = await adminCall(`/admin/recovery/${pending.userId}/complete`, { method: 'POST', body: {} });
  assert.equal(completed.status, 201);
  assert.equal(await keyExpiry(pending.userId), null);
  assert.equal((await adminCall(`/admin/recovery/${pending.userId}/complete`, { method: 'POST', body: { keyPolicy: 'ttl', keyTtlSeconds: 60 } })).status, 409);

  for (const bad of ['3600', 0, -5, 1.5, true]) {
    const badLabel = newLabel();
    const res = await adminCall('/admin/users', { method: 'POST', body: { label: badLabel, keyTtlSeconds: bad } });
    assert.equal(res.status, 400);
    assert.equal(res.body.error, 'invalid_ttl');
    assert.equal((await registryRows()).users.filter(u => u.label === badLabel).length, 0, 'rejected before anything is reserved');
  }
});

// Its own local runtime: the fault-injection proxies above hold live stub
// references to the shared registry, which would block evicting it.
test('F01-3, F01-4. registry v1 → v2 migration keeps every row; a legacy pending user gets no invented expiry and needs an explicit OWNER decision; repeated complete mints nothing new', async () => {
  const token = randomBytes(32).toString('base64url');
  seenSecrets.add(token);
  const fresh = createTestHarness({
    root,
    workers: [
      { configPath: 'wrangler.v2.jsonc', secrets: { ROUTING_SECRET: randomBytes(32).toString('base64url') } },
      { configPath: 'wrangler.admin.jsonc', vars: { ADMIN_AUTH_MODE: 'dev-token' }, secrets: { ADMIN_DEV_TOKEN: token } },
    ],
  });
  await fresh.listen();
  try {
    const freshAdmin = fresh.getWorker('vi-atlas-access-admin');
    const freshGateway = fresh.getWorker();
    const call = (p, { method = 'GET', body } = {}) => freshAdmin.fetch(ADMIN + p, {
      method,
      headers: { authorization: 'Bearer ' + token, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    }).then(parse);
    const freshExpiry = async (userId) => {
      const live = (await call('/admin/users/' + userId)).body.keys.find(k => k.status === 'unused' || k.status === 'claimed');
      return live.expiresAt === null ? null : Date.parse(live.expiresAt);
    };
    const freshLiveKeys = async (userId) => {
      const sql = await freshGateway.getDurableObjectStorage('ACCESS_USER', { name: 'user:' + userId });
      return (await sql.exec("SELECT COUNT(*) AS n FROM key WHERE status IN ('unused', 'claimed')"))[0].n;
    };

    // A ready user created normally, then the registry is turned back into a
    // v1 database (v2 columns gone) holding two creations interrupted under v1.
    const ready = await call('/admin/users', { method: 'POST', body: { label: newLabel(), keyTtlSeconds: 3600 } });
    assert.equal(ready.status, 201);
    const sql = await freshAdmin.getDurableObjectStorage('ACCESS_REGISTRY', { name: 'registry' });
    await sql.exec('ALTER TABLE users DROP COLUMN key_policy');
    await sql.exec('ALTER TABLE users DROP COLUMN key_expires_at');
    await sql.exec("UPDATE meta SET v = '1' WHERE k = 'schema_version'");
    const legacyId = randomBytes(16).toString('base64url');
    const otherId = randomBytes(16).toString('base64url');
    const legacyRequestId = newRequestId();
    for (const [userId, requestId] of [[legacyId, legacyRequestId], [otherId, newRequestId()]]) {
      await sql.exec(
        "INSERT INTO users (user_id, label, state, request_id, created_at, updated_at) VALUES (?, ?, 'pending', ?, ?, ?)",
        userId, 'legacy-' + userId.slice(0, 6), requestId, Date.now(), Date.now(),
      );
    }
    const rowsBefore = await sql.exec('SELECT user_id, label, state, request_id, created_at FROM users ORDER BY user_id');
    await freshAdmin.evictDurableObject('ACCESS_REGISTRY', { name: 'registry' });

    // The next start migrates: version 2, both columns back, every row preserved, nothing invented.
    const recovery = (await call('/admin/recovery')).body;
    const migrated = await freshAdmin.getDurableObjectStorage('ACCESS_REGISTRY', { name: 'registry' });
    assert.equal((await migrated.exec("SELECT v FROM meta WHERE k = 'schema_version'"))[0].v, '2');
    assert.deepEqual(await migrated.exec('SELECT user_id, label, state, request_id, created_at FROM users ORDER BY user_id'), rowsBefore);
    assert.equal((await migrated.exec('SELECT COUNT(*) AS n FROM users WHERE key_policy IS NOT NULL OR key_expires_at IS NOT NULL'))[0].n, 0);
    assert.ok(Number.isInteger(await freshExpiry(ready.body.user.userId)), 'the existing user and its key are untouched');

    // No guessing: neither complete nor a same-requestId retry mints a key.
    const legacy = recovery.pendingUsers.find(p => p.userId === legacyId);
    assert.equal(legacy.keyPolicy, 'unknown');
    assert.equal(legacy.keyDeadline, null);
    assert.match(legacy.recovery, /explicit keyPolicy/);
    const undecided = await call(`/admin/recovery/${legacyId}/complete`, { method: 'POST', body: {} });
    assert.equal(undecided.status, 409);
    assert.equal(undecided.body.error, 'key_policy_unknown');
    const retry = await call('/admin/users', { method: 'POST', body: { label: legacy.label, requestId: legacyRequestId } });
    assert.equal(retry.status, 409);
    assert.equal(retry.body.error, 'key_policy_unknown');
    assert.equal((await call(`/admin/recovery/${legacyId}/complete`, { method: 'POST', body: { keyPolicy: 'forever' } })).status, 400);
    assert.equal((await call(`/admin/recovery/${legacyId}/complete`, { method: 'POST', body: { keyPolicy: 'ttl' } })).status, 400);
    assert.equal((await call('/admin/recovery')).body.pendingUsers.find(p => p.userId === legacyId).accessUser, 'not_initialized');

    // The OWNER decides explicitly — here a 10-minute key.
    const decided = await call(`/admin/recovery/${legacyId}/complete`, { method: 'POST', body: { keyPolicy: 'ttl', keyTtlSeconds: 600 } });
    assert.equal(decided.status, 201);
    const expiry = await freshExpiry(legacyId);
    assert.ok(expiry !== null && expiry <= Date.now() + 600_000);

    // F01-4: repeating complete — with or without a decision — mints nothing.
    for (const body of [{}, { keyPolicy: 'none' }]) {
      const again = await call(`/admin/recovery/${legacyId}/complete`, { method: 'POST', body });
      assert.equal(again.status, 409);
      assert.ok(!('rawKey' in again.body));
    }
    assert.equal((await call('/admin/recovery/reconcile', { method: 'POST', body: {} })).status, 200);
    assert.equal(await freshLiveKeys(legacyId), 1);

    // F01-6: the recovered key logs in on this runtime's gateway.
    const loginRes = await fresh.fetch(ATLAS + '/auth/login', {
      method: 'POST', redirect: 'manual',
      headers: { origin: ATLAS, 'content-type': 'application/json' },
      body: JSON.stringify({ key: decided.body.rawKey }),
    });
    for (const line of loginRes.headers.getSetCookie()) seenSecrets.add(line.split(';')[0].split('=')[1]);
    assert.equal(loginRes.status, 302);

    // A legacy no-expiry key is also an explicit decision, never the default.
    const none = await call(`/admin/recovery/${otherId}/complete`, { method: 'POST', body: { keyPolicy: 'none' } });
    assert.equal(none.status, 201);
    assert.equal(await freshExpiry(otherId), null);

    // F01-5: the v2 columns hold policy metadata only — no key, digest or token.
    assertNoSecrets(JSON.stringify(await migrated.exec('SELECT * FROM users')));
  } finally {
    await fresh.close();
  }
});

test('16. no raw key, digest, token or cookie in the registry, the recovery views, or the runtime logs', async () => {
  const rows = JSON.stringify(await registryRows());
  assertNoSecrets(rows);
  assertNoSecrets(JSON.stringify((await adminCall('/admin/recovery')).body));
  assertNoSecrets(JSON.stringify(server.getLogs()));
});
