// P2.3 — Admin Worker + Access Manager DO backend, end to end, in Wrangler's
// LOCAL runtime: one createTestHarness server runs the Atlas gateway
// (wrangler.v2.jsonc, owner of AccessUser) and the Admin Worker
// (wrangler.admin.jsonc, binds AccessUser via script_name), so both act on the
// same Durable Object state. No account, login, remote binding or deploy.
// Every security check asserts status AND the absence of private data.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createManagerHandler } from '../manager/handler.mjs';
import { createRemoteAdminStore } from '../manager/remoteStore.mjs';
import { resolveManagerBackend } from '../manager/backend.mjs';
import { handleAdminRequest } from '../worker/admin/handler.mjs';

// Local-only run: no usage metrics leave this machine.
process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADMIN_WORKER = 'vi-atlas-access-admin';
const ATLAS = 'https://atlas.test';
const ADMIN = 'http://127.0.0.1';
// Unique, throwaway, test-only secrets for this run.
const ADMIN_TOKEN = randomBytes(32).toString('base64url');
const ROUTING_SECRET = randomBytes(32).toString('base64url');
const RATE_LIMIT_SALT = randomBytes(32).toString('base64url');
const SESSION = '__Host-vi2_session';
const DEVICE = '__Host-vi2_device';
const DIGEST_RE = /\b[0-9a-f]{64}\b/;

let server;
let gateway;
let admin;
let atlasSample; // a slice of real private Atlas content
const seenSecrets = new Set([ADMIN_TOKEN, ROUTING_SECRET, RATE_LIMIT_SALT]);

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
  admin = server.getWorker(ADMIN_WORKER);
  const css = fs.readFileSync(path.join(root, '.site-dist', 'style.css'), 'utf8');
  atlasSample = css.slice(Math.floor(css.length / 2), Math.floor(css.length / 2) + 60);
});

after(async () => {
  await server?.close();
});

// ---- helpers ---------------------------------------------------------------

function adminFetch(p, { method = 'GET', body, token = ADMIN_TOKEN, headers = {}, base = ADMIN } = {}) {
  return admin.fetch(base + p, {
    method,
    headers: {
      ...(token ? { authorization: 'Bearer ' + token } : {}),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function adminJson(p, options) {
  const res = await adminFetch(p, options);
  const text = await res.text();
  assertNoSecrets(text);
  return { status: res.status, body: text ? JSON.parse(text) : null, text };
}

async function createUser(label = 'p23-test-' + randomBytes(3).toString('hex')) {
  const res = await adminFetch('/admin/users', { method: 'POST', body: { label } });
  assert.equal(res.status, 201);
  const created = await res.json();
  seenSecrets.add(created.rawKey);
  return { userId: created.user.userId, label, rawKey: created.rawKey, created };
}

const userState = async (userId) => (await adminJson('/admin/users/' + userId)).body;

function atlas(p, { cookie, method = 'GET', accept = 'text/html', headers = {} } = {}) {
  return server.fetch(ATLAS + p, { method, redirect: 'manual', headers: { accept, ...(cookie ? { cookie } : {}), ...headers } });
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
    const idx = pair.indexOf('=');
    cookies[pair.slice(0, idx)] = pair.slice(idx + 1);
  }
  for (const value of Object.values(cookies)) if (value) seenSecrets.add(value);
  return {
    status: res.status,
    cookie: cookies[SESSION] ? `${SESSION}=${cookies[SESSION]}; ${DEVICE}=${cookies[DEVICE]}` : null,
    device: cookies[DEVICE] ? `${DEVICE}=${cookies[DEVICE]}` : null,
  };
}

async function assertAtlasOpen(cookie) {
  const res = await atlas('/style.css', { cookie });
  assert.equal(res.status, 200);
  assert.ok((await res.text()).includes(atlasSample));
}

async function assertAtlasClosed(cookie) {
  const res = await atlas('/style.css', { cookie });
  assert.ok([302, 401].includes(res.status), `expected a denial, got ${res.status}`);
  const body = await res.text();
  assert.ok(!body.includes(atlasSample));
}

function assertNoSecrets(text) {
  for (const secret of seenSecrets) assert.ok(!text.includes(secret), 'a secret leaked into a response');
  assert.doesNotMatch(text, DIGEST_RE, 'a digest leaked into a response');
  assert.doesNotMatch(text, /vi2s\.[A-Za-z0-9_-]{22}\./, 'a session token leaked into a response');
  assert.doesNotMatch(text, /"(activeSessionId|sessionId|deviceId|digest)"\s*:/, 'an internal id or digest field leaked');
}

// ---- 1–9: Admin Worker drives the same Durable Objects the gateway uses -----

test('1. create user through the Admin Worker: raw key once, state without secrets', async () => {
  const { userId, label, created } = await createUser();
  assert.match(created.rawKey, /^vi2\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/);
  assert.equal(created.key.status, 'unused');
  assert.ok(!('digest' in created.key));

  const state = await userState(userId);
  assert.equal(state.user.label, label);
  assert.equal(state.user.status, 'active');
  assert.equal(state.keys[0].status, 'unused');
  assert.equal(state.device, null);
  assert.equal(state.session, null);
  const list = await adminJson('/admin/users');
  const row = list.body.users.find(u => u.user.userId === userId);
  assert.equal(row.registryState, 'ready');
  assert.ok(!list.text.includes(created.rawKey), 'the raw key is never shown again');

  const again = await adminJson('/admin/users', { method: 'POST', body: { label: 'dup', requestId: 'fixed-request-id-1' } });
  assert.equal(again.status, 201);
  const retry = await adminJson('/admin/users', { method: 'POST', body: { label: 'dup', requestId: 'fixed-request-id-1' } });
  assert.equal(retry.status, 409, 'a retried create never mints a second key');
  assert.equal(retry.body.error, 'already_created');
});

test('2–3. the new key logs into Atlas, and the Admin Worker reads the same Durable Object state', async () => {
  const { userId, rawKey } = await createUser();
  const session = await login(rawKey);
  assert.equal(session.status, 302);
  await assertAtlasOpen(session.cookie);

  const state = await userState(userId);
  assert.equal(state.keys[0].status, 'claimed');
  assert.equal(state.device.claimed, true);
  assert.equal(state.session.status, 'active');
  assert.ok(state.lastLoginAt);
});

test('4. revoke session via the Admin Worker denies assets immediately', async () => {
  const { userId, rawKey } = await createUser();
  const session = await login(rawKey);
  await assertAtlasOpen(session.cookie);
  assert.equal((await adminJson(`/admin/users/${userId}/revoke-session`, { method: 'POST', body: {} })).status, 200);
  await assertAtlasClosed(session.cookie);
  assert.equal((await userState(userId)).session, null);
});

test('5. revoke key blocks future login and ends the session', async () => {
  const { userId, rawKey } = await createUser();
  const session = await login(rawKey);
  assert.equal((await adminJson(`/admin/users/${userId}/revoke-key`, { method: 'POST', body: {} })).status, 200);
  await assertAtlasClosed(session.cookie);
  assert.equal((await login(rawKey, session.device)).status, 401);
  assert.equal((await userState(userId)).keys[0].status, 'revoked');
  assert.equal((await adminJson(`/admin/users/${userId}/revoke-key`, { method: 'POST', body: {} })).status, 404);
});

test('6. reset device clears binding and session; exactly one new device can claim', async () => {
  const { userId, rawKey } = await createUser();
  const first = await login(rawKey);
  assert.equal((await adminJson(`/admin/users/${userId}/reset-device`, { method: 'POST', body: {} })).status, 200);
  await assertAtlasClosed(first.cookie);
  const state = await userState(userId);
  assert.equal(state.device, null);
  assert.equal(state.session, null);
  assert.equal(state.keys[0].status, 'unused');

  const second = await login(rawKey);
  assert.equal(second.status, 302);
  await assertAtlasOpen(second.cookie);
  assert.equal((await login(rawKey, first.device)).status, 401, 'the old device is no longer bound');
});

test('7. replace key invalidates the old key; a stale version is rejected', async () => {
  const { userId, rawKey } = await createUser();
  const session = await login(rawKey);
  const replaced = await adminFetch(`/admin/users/${userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1 } });
  assert.equal(replaced.status, 200);
  const { rawKey: newKey } = await replaced.json();
  seenSecrets.add(newKey);

  await assertAtlasClosed(session.cookie);
  assert.equal((await login(rawKey, session.device)).status, 401);
  const fresh = await login(newKey, session.device);
  assert.equal(fresh.status, 302);
  await assertAtlasOpen(fresh.cookie);

  const stale = await adminJson(`/admin/users/${userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1 } });
  assert.equal(stale.status, 409);
  assert.equal(stale.body.error, 'version_conflict');
  assert.ok(!stale.text.includes('rawKey'));
});

test('8–9. disable denies access; re-enable restores only the bound device, not the old session', async () => {
  const { userId, rawKey } = await createUser();
  const session = await login(rawKey);
  const disabled = await adminJson(`/admin/users/${userId}/status`, { method: 'POST', body: { status: 'disabled' } });
  assert.equal(disabled.body.user.status, 'disabled');
  await assertAtlasClosed(session.cookie);
  assert.equal((await login(rawKey, session.device)).status, 401);

  await adminJson(`/admin/users/${userId}/status`, { method: 'POST', body: { status: 'active' } });
  await assertAtlasClosed(session.cookie);
  assert.equal((await login(rawKey)).status, 401, 'another device still cannot use the claimed key');
  const back = await login(rawKey, session.device);
  assert.equal(back.status, 302);
  await assertAtlasOpen(back.cookie);
  assert.equal((await adminJson(`/admin/users/${userId}/status`, { method: 'POST', body: { status: 'root' } })).status, 400);
});

// ---- 10: the Manager, through its DO adapter, end to end -------------------

test('10. Manager (DO mode): create → Atlas login → revoke via Manager; state never carries secrets', async () => {
  const ownerToken = randomBytes(24).toString('base64url');
  seenSecrets.add(ownerToken);
  const store = createRemoteAdminStore({ baseUrl: ADMIN, token: ADMIN_TOKEN, fetchImpl: (url, init) => admin.fetch(url, init) });
  const manager = createManagerHandler({
    store, ownerToken, origin: 'http://127.0.0.1:4176', host: '127.0.0.1:4176', backendLabel: 'Durable Objects via http://127.0.0.1:8788',
  });
  const call = (p, method = 'GET', body) => manager(new Request('http://127.0.0.1:4176' + p, {
    method,
    headers: {
      host: '127.0.0.1:4176', 'x-owner-token': ownerToken,
      ...(method === 'GET' ? {} : { origin: 'http://127.0.0.1:4176', 'content-type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  }));

  const page = await (await manager(new Request('http://127.0.0.1:4176/', { headers: { host: '127.0.0.1:4176' } }))).text();
  assert.match(page, /Storage: Durable Objects via http:\/\/127\.0\.0\.1:8788/);
  assertNoSecrets(page);

  const created = await (await call('/api/users', 'POST', { label: 'manager-e2e' })).json();
  seenSecrets.add(created.rawKey);
  assert.match(created.rawKey, /^vi2\./);
  const userId = created.user.userId;

  const session = await login(created.rawKey);
  await assertAtlasOpen(session.cookie);

  const stateRes = await call('/api/state');
  const stateText = await stateRes.text();
  assertNoSecrets(stateText);
  const row = JSON.parse(stateText).users.find(u => u.user.userId === userId);
  assert.equal(row.user.label, 'manager-e2e');
  assert.equal(row.keys[0].status, 'claimed');
  assert.deepEqual(Object.keys(row.device), ['claimed', 'boundAt']);
  assert.equal(row.session.status, 'active');
  assert.ok(row.lastLoginAt);

  assert.equal((await call(`/api/users/${userId}/revoke-session`, 'POST', {})).status, 200);
  await assertAtlasClosed(session.cookie);
  assert.equal((await call(`/api/users/${userId}/revoke-session`, 'POST', {})).status, 404);

  const replaced = await (await call(`/api/users/${userId}/replace-key`, 'POST', {})).json();
  seenSecrets.add(replaced.rawKey);
  assert.equal((await login(created.rawKey, session.device)).status, 401);
  assert.equal((await login(replaced.rawKey, session.device)).status, 302);
  assertNoSecrets(await (await call('/api/state')).text());
});

// ---- 11–14: authentication and isolation ------------------------------------

test('11. missing admin auth is denied on every path with no data', async () => {
  const { userId, label } = await createUser();
  for (const [p, method] of [
    ['/admin/users', 'GET'], ['/admin/users', 'POST'], [`/admin/users/${userId}`, 'GET'],
    [`/admin/users/${userId}/revoke-session`, 'POST'], ['/admin/nothing-here', 'GET'], ['/', 'GET'],
  ]) {
    const res = await adminFetch(p, { method, token: null, body: method === 'POST' ? { label: 'x' } : undefined });
    assert.equal(res.status, 401, p);
    const body = await res.text();
    assert.equal(body, JSON.stringify({ error: 'unauthorized' }));
    assert.ok(!body.includes(label) && !body.includes(userId));
  }
});

test('12. invalid admin auth is denied: wrong token, wrong carrier, browser origin, non-loopback host, no/unknown mode', async () => {
  const { label } = await createUser();
  const attempts = [
    { token: randomBytes(32).toString('base64url') },
    { token: ADMIN_TOKEN.slice(0, -1) + (ADMIN_TOKEN.endsWith('A') ? 'B' : 'A') },
    { token: null, headers: { authorization: 'bearer ' + ADMIN_TOKEN } },
    { token: null, headers: { authorization: 'Basic ' + Buffer.from('owner:' + ADMIN_TOKEN).toString('base64') } },
    { token: null, headers: { 'x-admin-token': ADMIN_TOKEN } },
    { token: null, path: '/admin/users?token=' + ADMIN_TOKEN },
    { headers: { origin: 'http://127.0.0.1:4176' } },
    { base: 'http://atlas-admin.example' },
  ];
  for (const attempt of attempts) {
    const res = await adminFetch(attempt.path ?? '/admin/users', attempt);
    assert.equal(res.status, 401);
    const body = await res.text();
    assert.ok(!body.includes(label));
  }

  // Mode boundary, exercised directly: unset → 503; a well-formed but
  // incomplete config (missing ADMIN_DEV_TOKEN, or — since P2.4-B2 —
  // cloudflare-access without its ADMIN_ACCESS_* config) fails closed with
  // the same 503, never a 401 that would imply the mode itself is wired up.
  // A fully-configured cloudflare-access mode with no JWT at all correctly
  // answers 401 (the exhaustive JWT scenarios live in
  // tests/access-v2-admin-auth.test.mjs).
  const fakeEnv = (mode) => ({ ADMIN_AUTH_MODE: mode, ADMIN_DEV_TOKEN: ADMIN_TOKEN, ACCESS_USER: {}, ACCESS_REGISTRY: {} });
  const request = () => new Request(ADMIN + '/admin/users', { headers: { authorization: 'Bearer ' + ADMIN_TOKEN } });
  assert.equal((await handleAdminRequest(request(), fakeEnv(undefined))).status, 503);
  assert.equal((await handleAdminRequest(request(), fakeEnv('anything-else'))).status, 503);
  assert.equal((await handleAdminRequest(request(), { ...fakeEnv('dev-token'), ADMIN_DEV_TOKEN: 'short' })).status, 503);
  assert.equal((await handleAdminRequest(request(), fakeEnv('cloudflare-access'))).status, 503, 'cloudflare-access without ADMIN_ACCESS_* config must fail closed, not fall back to a bare denial');

  const configuredAccessEnv = {
    ADMIN_AUTH_MODE: 'cloudflare-access',
    ADMIN_ACCESS_TEAM_DOMAIN: 'test-team.cloudflareaccess.com',
    ADMIN_ACCESS_AUD: 'c'.repeat(64),
    ADMIN_ACCESS_SERVICE_CLIENT_ID: '0123456789abcdef0123456789abcdef.access',
    ACCESS_USER: {}, ACCESS_REGISTRY: {},
  };
  assert.equal((await handleAdminRequest(request(), configuredAccessEnv)).status, 401, 'no Cf-Access-Jwt-Assertion header at all → unauthorized, not a crash');
});

test('13. the admin API does not exist on the Atlas gateway', async () => {
  const { userId, label, rawKey } = await createUser();
  const session = await login(rawKey);
  const paths = ['/admin/users', `/admin/users/${userId}`, `/admin/users/${userId}/revoke-key`];
  for (const p of paths) {
    for (const cookie of [undefined, session.cookie]) {
      for (const method of ['GET', 'POST']) {
        const res = await atlas(p, {
          cookie, method, accept: 'application/json',
          headers: { authorization: 'Bearer ' + ADMIN_TOKEN, ...(method === 'POST' ? { origin: ATLAS } : {}) },
        });
        assert.ok([302, 401, 404, 405].includes(res.status), `${method} ${p} → ${res.status}`);
        const body = await res.text();
        assert.ok(!body.includes(label) && !body.includes('"users"') && !body.includes('rawKey'));
      }
    }
  }
  await assertAtlasOpen(session.cookie);
});

test('14. the registry cannot bypass per-user Durable Object checks', async () => {
  const fakeUserId = randomBytes(16).toString('base64url');
  const registrySql = await admin.getDurableObjectStorage('ACCESS_REGISTRY', { name: 'registry' });
  await registrySql.exec(
    "INSERT INTO users (user_id, label, state, request_id, created_at, updated_at) VALUES (?, 'injected', 'ready', ?, 0, 0)",
    fakeUserId, 'injected-' + fakeUserId.slice(0, 8),
  );

  const forgedKey = `vi2.${fakeUserId}.${'A'.repeat(22)}.${'B'.repeat(43)}`;
  assert.equal((await login(forgedKey)).status, 401, 'a registry row grants nothing');
  const row = (await adminJson('/admin/users')).body.users.find(u => u.user.userId === fakeUserId);
  assert.equal(row.user.status, 'pending');
  assert.deepEqual(row.keys, []);
  assert.equal((await adminJson(`/admin/users/${fakeUserId}`)).status, 404, 'no user object behind it');

  const unregistered = randomBytes(16).toString('base64url');
  assert.equal((await adminJson(`/admin/users/${unregistered}/status`, { method: 'POST', body: { status: 'active' } })).status, 404);

  const dump = [];
  for (const table of ['users', 'audit']) dump.push(...(await registrySql.exec(`SELECT * FROM ${table}`)));
  assertNoSecrets(JSON.stringify(dump));
});

// ---- P2.4-B1: bounded body reading on the Admin Worker ---------------------

test('P2.4-B1 6. an admin body over 4096 bytes is rejected with 413', async () => {
  const res = await adminFetch('/admin/users', { method: 'POST', body: { label: 'x'.repeat(5000) } });
  assert.equal(res.status, 413);
  const text = await res.text();
  assertNoSecrets(text);
  assert.equal(text, JSON.stringify({ error: 'payload_too_large' }));
});

test('P2.4-B1 7. an unauthorized admin request never reads the body: an oversized body from an unauthenticated caller still gets 401, not 413', async () => {
  const res = await adminFetch('/admin/users', { method: 'POST', token: null, body: { label: 'x'.repeat(5000) } });
  assert.equal(res.status, 401);
  assert.equal(await res.text(), JSON.stringify({ error: 'unauthorized' }));
});

test('P2.4-B1 malformed admin JSON body is rejected with a safe 400, not folded into an empty body', async () => {
  const res = await admin.fetch(ADMIN + '/admin/users', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + ADMIN_TOKEN, 'content-type': 'application/json' },
    body: '{not valid json',
  });
  assert.equal(res.status, 400);
  const text = await res.text();
  assertNoSecrets(text);
  assert.equal(text, JSON.stringify({ error: 'invalid_json' }));
});

// ---- 15–16: persistence and the unchanged local mode -----------------------

test('15. restarting both Durable Objects preserves users, keys, devices and sessions', async () => {
  const { userId, rawKey } = await createUser();
  const session = await login(rawKey);
  const before = await userState(userId);

  await gateway.evictDurableObject('ACCESS_USER', { name: 'user:' + userId });
  await admin.evictDurableObject('ACCESS_REGISTRY', { name: 'registry' });

  assert.deepEqual(await userState(userId), before);
  assert.ok((await adminJson('/admin/users')).body.users.some(u => u.user.userId === userId));
  await assertAtlasOpen(session.cookie);
  assert.equal((await login(rawKey)).status, 401, 'the device binding survived the restart');
});

test('16. local JSON mode is still the default and still works; DO mode needs explicit, safe config', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vi-p23-local-'));
  try {
    const localStoreFile = path.join(dir, 'store.json');
    const local = resolveManagerBackend({}, { localStoreFile });
    assert.equal(local.mode, 'local');
    assert.equal(local.label, 'local JSON store');

    const ownerToken = randomBytes(24).toString('base64url');
    const manager = createManagerHandler({ store: local.store, ownerToken, origin: 'http://127.0.0.1:4176', host: '127.0.0.1:4176' });
    const headers = { host: '127.0.0.1:4176', 'x-owner-token': ownerToken, origin: 'http://127.0.0.1:4176', 'content-type': 'application/json' };
    const created = await (await manager(new Request('http://127.0.0.1:4176/api/users', { method: 'POST', headers, body: JSON.stringify({ label: 'local-mode' }) }))).json();
    const auth = await local.store.authenticate(created.rawKey, {});
    assert.equal(auth.ok, true);
    const stateText = await (await manager(new Request('http://127.0.0.1:4176/api/state', { headers }))).text();
    assert.ok(stateText.includes('local-mode'));
    for (const secret of [created.rawKey, auth.sessionId, auth.deviceId]) assert.ok(!stateText.includes(secret), 'local cookie values must not appear');
    assert.ok(fs.existsSync(localStoreFile), 'local mode writes only the file it was given');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  const tokenFile = () => 'x'.repeat(40);
  const doEnv = { MANAGER_BACKEND: 'do', MANAGER_ADMIN_URL: 'http://127.0.0.1:8788', MANAGER_ADMIN_TOKEN_FILE: 'outside-repo.token' };
  assert.equal(resolveManagerBackend(doEnv, { readFile: tokenFile }).mode, 'do');
  assert.equal(resolveManagerBackend({ ...doEnv, MANAGER_ADMIN_URL: 'https://admin.example' }, { readFile: tokenFile }).mode, 'do');
  for (const bad of [
    { ...doEnv, MANAGER_ADMIN_URL: undefined },
    { ...doEnv, MANAGER_ADMIN_URL: 'http://192.168.1.5:8788' },
    { ...doEnv, MANAGER_ADMIN_URL: 'http://127.0.0.1:8788/?token=abc' },
    { ...doEnv, MANAGER_ADMIN_TOKEN_FILE: undefined },
    { ...doEnv, MANAGER_BACKEND: 'remote' },
  ]) {
    assert.throws(() => resolveManagerBackend(bad, { readFile: tokenFile }));
  }
  assert.throws(() => resolveManagerBackend(doEnv, { readFile: () => 'short' }));
});

// ---- P2.4-B3: Admin Worker rate limiting (M-03) ----------------------------
// The tests below reconfigure the harness, so they run last.

test('P2.4-B3 4&5. admin: ADMIN_RATE_LIMIT_MODE=enforced with a missing rate-limit binding, or one whose call throws, fails closed before authenticate() ever runs', async () => {
  const devTokenEnv = { ADMIN_AUTH_MODE: 'dev-token', ADMIN_DEV_TOKEN: ADMIN_TOKEN, ACCESS_USER: {}, ACCESS_REGISTRY: {} };
  const req = () => new Request(ADMIN + '/admin/users', { headers: { authorization: 'Bearer ' + ADMIN_TOKEN, 'cf-connecting-ip': '203.0.113.9' } });

  const missingBinding = await handleAdminRequest(req(), { ...devTokenEnv, ADMIN_RATE_LIMIT_MODE: 'enforced', RATE_LIMIT_IP_SALT: 'x'.repeat(32) });
  assert.equal(missingBinding.status, 503);
  assert.equal(await missingBinding.text(), JSON.stringify({ error: 'unavailable' }));

  const throwingBinding = { limit: async () => { throw new Error('ratelimit backend down'); } };
  const broken = await handleAdminRequest(req(), {
    ...devTokenEnv, ADMIN_RATE_LIMIT_MODE: 'enforced', RATE_LIMIT_IP_SALT: 'x'.repeat(32), ADMIN_AUTH_RATE_LIMITER: throwingBinding,
  });
  assert.equal(broken.status, 503);
  assert.equal(await broken.text(), JSON.stringify({ error: 'unavailable' }));
});

test('P2.4-B3 6. admin authentication remains mandatory even when the auth-attempt rate limit itself is satisfied', async () => {
  const passingBinding = { limit: async () => ({ success: true }) };
  const env = {
    ADMIN_AUTH_MODE: 'dev-token', ADMIN_DEV_TOKEN: ADMIN_TOKEN, ACCESS_USER: {}, ACCESS_REGISTRY: {},
    ADMIN_RATE_LIMIT_MODE: 'enforced', RATE_LIMIT_IP_SALT: 'x'.repeat(32), ADMIN_AUTH_RATE_LIMITER: passingBinding,
  };
  const noAuth = await handleAdminRequest(new Request(ADMIN + '/admin/users', { headers: { 'cf-connecting-ip': '203.0.113.9' } }), env);
  assert.equal(noAuth.status, 401, 'being within the rate limit is not the same as being authenticated');
});

test('P2.4-B3 production enforcement: ADMIN_ENV=production cannot run with rate limiting left off, nor with it enforced but unconfigured', async () => {
  const workingBinding = { limit: async () => ({ success: true }) };
  const fakeRegistry = { idFromName: () => ({}), get: () => ({ list: async () => [] }) };
  const baseEnv = { ADMIN_AUTH_MODE: 'dev-token', ADMIN_DEV_TOKEN: ADMIN_TOKEN, ACCESS_USER: {}, ACCESS_REGISTRY: fakeRegistry, ADMIN_ENV: 'production' };
  const req = () => new Request(ADMIN + '/admin/users', { headers: { authorization: 'Bearer ' + ADMIN_TOKEN, 'cf-connecting-ip': '203.0.113.9' } });

  // Production with the mode left unset (local dev's default) is rejected —
  // "disabled" rate limiting is not a valid production configuration, even
  // with an otherwise-working binding configured.
  for (const mode of [undefined, 'disabled', 'local']) {
    const res = await handleAdminRequest(req(), { ...baseEnv, ADMIN_RATE_LIMIT_MODE: mode, ADMIN_AUTH_RATE_LIMITER: workingBinding, RATE_LIMIT_IP_SALT: 'x'.repeat(32) });
    assert.equal(res.status, 503, `ADMIN_RATE_LIMIT_MODE=${mode} must not be accepted in production`);
    assert.equal(await res.text(), JSON.stringify({ error: 'unavailable' }));
  }

  // Production with the mode correctly "enforced" but no binding configured
  // is also rejected — enforced-but-unconfigured is still a config error.
  const noBinding = await handleAdminRequest(req(), { ...baseEnv, ADMIN_RATE_LIMIT_MODE: 'enforced', RATE_LIMIT_IP_SALT: 'x'.repeat(32) });
  assert.equal(noBinding.status, 503);

  // A correctly enforced + configured rate limit doesn't wrongly block a
  // legitimate request. (ADMIN_ENV is deliberately omitted here: B2 already
  // forbids dev-token entirely once ADMIN_ENV=production — worker/admin/auth.mjs
  // — so combining that with dev-token would only prove B2's unrelated rule,
  // not this one. The rejected cases above, which never reach the
  // authenticator at all, already fully cover the production-mandatory gate
  // itself.)
  const working = await handleAdminRequest(req(), { ...baseEnv, ADMIN_ENV: undefined, ADMIN_RATE_LIMIT_MODE: 'enforced', ADMIN_AUTH_RATE_LIMITER: workingBinding, RATE_LIMIT_IP_SALT: 'x'.repeat(32) });
  assert.equal(working.status, 200, 'within the (satisfied) limit, a correctly authenticated request proceeds normally');
});

test('P2.4-B3 1,2,3,7,8,9,10,11. admin rate limiting end to end: separate auth-attempt and mutation scopes, correct 429/Retry-After, reads unaffected, normal create/revoke flows still correct within the limit', async () => {
  await server.update({
    root,
    workers: [
      { configPath: 'wrangler.v2.jsonc', secrets: { ROUTING_SECRET } },
      {
        configPath: 'wrangler.admin.jsonc',
        vars: { ADMIN_AUTH_MODE: 'dev-token', ADMIN_RATE_LIMIT_MODE: 'enforced' },
        secrets: { ADMIN_DEV_TOKEN: ADMIN_TOKEN, RATE_LIMIT_IP_SALT: RATE_LIMIT_SALT },
      },
    ],
  });
  admin = server.getWorker(ADMIN_WORKER);
  gateway = server.getWorker();

  // Every request (GET included) consumes the per-IP auth-attempt budget —
  // that is the point of throttling authentication *attempts*, not just
  // mutations — so each phase below uses its own IP to keep the three
  // scopes (reads-vs-mutation-bucket, mutation-limit, auth-attempt-limit)
  // from accidentally sharing a budget and producing a false result.
  const readsIp = '203.0.113.20';
  const mutationIp = '203.0.113.11';
  const authedGet = (ip) => admin.fetch(ADMIN + '/admin/users', { headers: { authorization: 'Bearer ' + ADMIN_TOKEN, 'cf-connecting-ip': ip } });
  const createCall = (label, ip) => admin.fetch(ADMIN + '/admin/users', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + ADMIN_TOKEN, 'cf-connecting-ip': ip, 'content-type': 'application/json' },
    body: JSON.stringify({ label }),
  });
  const revokeSessionCall = (userId, ip) => admin.fetch(ADMIN + `/admin/users/${userId}/revoke-session`, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + ADMIN_TOKEN, 'cf-connecting-ip': ip, 'content-type': 'application/json' },
    body: '{}',
  });

  // Reads (GET) are not mutation-rate-limited: 25 of them, well past
  // ADMIN_MUTATION_RATE_LIMIT (20), must all still succeed. (A separate IP,
  // since each GET still counts against ITS OWN auth-attempt budget.)
  for (let i = 0; i < 25; i++) assert.equal((await authedGet(readsIp)).status, 200, `read ${i + 1} must not consume the mutation bucket`);

  // The mutation bucket is one fixed, global scope — shared by every kind of
  // mutating call, regardless of caller IP — so it is exhausted once, in
  // total, across this whole phase. 17 plain creates, then one create +
  // revoke-session pair (proving a normal flow is still correct while
  // genuinely under the limit, not just that denial works), then one more
  // create to land exactly on the cap of 20.
  for (let i = 0; i < 17; i++) assert.equal((await createCall('rl-test-' + i, mutationIp)).status, 201, `create ${i + 1} must still succeed within the mutation limit`);

  const demoCreate = await createCall('rl-test-demo', mutationIp);
  assert.equal(demoCreate.status, 201);
  const demoUser = await demoCreate.json();
  seenSecrets.add(demoUser.rawKey);
  const demoRevoke = await revokeSessionCall(demoUser.user.userId, mutationIp);
  assert.equal(demoRevoke.status, 404, 'the call reached runAction() correctly (no active session yet) — proving the normal flow still works within the limit');

  const finalCreate = await createCall('rl-test-final', mutationIp);
  assert.equal(finalCreate.status, 201, 'the 20th mutating call lands exactly on the limit and must still succeed');
  const finalUser = await finalCreate.json();
  seenSecrets.add(finalUser.rawKey);

  // ...the 21st mutating call of ANY kind — even a different action — is 429.
  const overCreate = await createCall('rl-test-over', mutationIp);
  assert.equal(overCreate.status, 429);
  assert.equal(overCreate.headers.get('retry-after'), '60');
  const overText = await overCreate.text();
  assert.equal(overText, JSON.stringify({ error: 'rate_limited' }));
  assert.ok(!overText.includes(ADMIN_TOKEN) && !overText.includes(RATE_LIMIT_SALT) && !overText.includes(mutationIp));

  const overRevoke = await revokeSessionCall(finalUser.user.userId, mutationIp);
  assert.equal(overRevoke.status, 429, 'a different mutating action shares the same exhausted bucket');

  // Reads still work even while the mutation bucket is exhausted.
  assert.equal((await authedGet(readsIp)).status, 200);

  // The auth-attempt scope is separate from the mutation scope: a flood of
  // WRONG-token requests (rejected before route() ever runs, so they never
  // touch the mutation bucket) exhausts ADMIN_AUTH_RATE_LIMIT (30) on its own.
  const authIp = '198.51.100.12';
  let authLimited = null;
  for (let i = 0; i < 35 && !authLimited; i++) {
    const res = await admin.fetch(ADMIN + '/admin/users', { headers: { authorization: 'Bearer wrong-token-value', 'cf-connecting-ip': authIp } });
    if (res.status === 429) authLimited = res;
    else assert.equal(res.status, 401);
  }
  assert.ok(authLimited, 'the auth-attempt limit must eventually trigger on its own IP/scope');
  assert.equal(authLimited.headers.get('retry-after'), '60');

  // Restore the original (no-rate-limit) harness config, as a safety net for
  // anything declared after this test.
  await server.update({
    root,
    workers: [
      { configPath: 'wrangler.v2.jsonc', secrets: { ROUTING_SECRET } },
      { configPath: 'wrangler.admin.jsonc', vars: { ADMIN_AUTH_MODE: 'dev-token' }, secrets: { ADMIN_DEV_TOKEN: ADMIN_TOKEN } },
    ],
  });
  admin = server.getWorker(ADMIN_WORKER);
  gateway = server.getWorker();
});

// ---- P2.4-C M-06: replace-key through the Admin API never extends access ----

test('M-06 1, 5, 6, 9. Admin replace-key of a limited key: identical deadline, old key and session dead at once, no secrets in responses', async () => {
  const res = await adminFetch('/admin/users', { method: 'POST', body: { label: 'm06-limited', keyTtlSeconds: 3600 } });
  assert.equal(res.status, 201);
  const created = await res.json();
  seenSecrets.add(created.rawKey);
  const userId = created.user.userId;
  const deadline = created.key.expiresAt;
  assert.ok(deadline);

  const session = await login(created.rawKey);
  await assertAtlasOpen(session.cookie);
  const replaced = await adminFetch(`/admin/users/${userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1 } });
  assert.equal(replaced.status, 200);
  const body = await replaced.json();
  seenSecrets.add(body.rawKey);
  assert.equal(body.key.expiresAt, deadline, 'the replacement keeps the exact deadline');

  await assertAtlasClosed(session.cookie);
  assert.equal((await login(created.rawKey, session.device)).status, 401, 'the previous key is invalid');
  const fresh = await login(body.rawKey, session.device);
  assert.equal(fresh.status, 302);
  await assertAtlasOpen(fresh.cookie);

  const state = await adminJson('/admin/users/' + userId); // assertNoSecrets inside
  assert.ok(state.body.keys.every(k => k.expiresAt === deadline), 'no key ever got a later deadline');
  const stale = await adminJson(`/admin/users/${userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1 } });
  assert.equal(stale.status, 409);
  assert.equal(stale.body.error, 'version_conflict');
});

test('M-06 2, 3. Admin replace-key: unlimited stays unlimited; an expired key is refused with an explicit reason and no new key', async () => {
  const unlimited = await createUser();
  const replaced = await adminJson(`/admin/users/${unlimited.userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1 } });
  assert.equal(replaced.status, 200);
  seenSecrets.add(replaced.body.rawKey);
  assert.equal(replaced.body.key.expiresAt, null);

  const res = await adminFetch('/admin/users', { method: 'POST', body: { label: 'm06-expiring', keyTtlSeconds: 1 } });
  const expiring = await res.json();
  seenSecrets.add(expiring.rawKey);
  await new Promise(resolve => setTimeout(resolve, 1500));
  const refused = await adminJson(`/admin/users/${expiring.user.userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1 } });
  assert.equal(refused.status, 409);
  assert.deepEqual(refused.body, { error: 'key_expired', recovery: 'extension_requires_explicit_owner_action' });
  const after = await userState(expiring.user.userId);
  assert.equal(after.user.keyVersion, 1);
  assert.equal(after.keys.length, 1, 'no replacement key was minted');
});

test('M-06 4. concurrent Admin replace-key of a limited key: one success, the rest version_conflict, one live key with the original deadline', async () => {
  const res = await adminFetch('/admin/users', { method: 'POST', body: { label: 'm06-race', keyTtlSeconds: 3600 } });
  const created = await res.json();
  seenSecrets.add(created.rawKey);
  const results = await Promise.all(Array.from({ length: 5 }, () => adminJson(`/admin/users/${created.user.userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1 } })));
  const wins = results.filter(r => r.status === 200);
  assert.equal(wins.length, 1);
  for (const r of results.filter(r => r.status !== 200)) {
    assert.equal(r.status, 409);
    assert.equal(r.body.error, 'version_conflict');
  }
  seenSecrets.add(wins[0].body.rawKey);
  const state = await userState(created.user.userId);
  const live = state.keys.filter(k => k.status === 'unused' || k.status === 'claimed');
  assert.equal(live.length, 1);
  assert.equal(live[0].expiresAt, created.key.expiresAt);
});

test('M-06 8. Manager (local mode) maps an expired key to an explicit 409, not "user not found"', async () => {
  const { createDomainStore, createMemoryBackend } = await import('../worker/v2/store.mjs');
  const store = createDomainStore(createMemoryBackend(), { keyTtlSeconds: 1 });
  const ownerToken = randomBytes(24).toString('base64url');
  const manager = createManagerHandler({ store, ownerToken, origin: 'http://127.0.0.1:4176', host: '127.0.0.1:4176' });
  const { user } = await store.createUser('m06-local-manager');
  await new Promise(resolve => setTimeout(resolve, 1100));
  const res = await manager(new Request(`http://127.0.0.1:4176/api/users/${user.userId}/replace-key`, {
    method: 'POST',
    headers: { host: '127.0.0.1:4176', 'x-owner-token': ownerToken, origin: 'http://127.0.0.1:4176', 'content-type': 'application/json' },
    body: '{}',
  }));
  assert.equal(res.status, 409);
  assert.deepEqual(await res.json(), { error: 'key_expired' });
});

// ---- P2.6: key TTL bounds and enforcement end to end ------------------------

test('P2.6 1. Admin create and replace-key accept a TTL only as a whole number of seconds up to one year', async () => {
  const { MAX_KEY_TTL_SECONDS } = await import('../worker/admin/handler.mjs');
  assert.equal(MAX_KEY_TTL_SECONDS, 365 * 24 * 3600);
  for (const keyTtlSeconds of [0, -1, 1.5, '60', true, MAX_KEY_TTL_SECONDS + 1]) {
    const res = await adminJson('/admin/users', { method: 'POST', body: { label: 'p26-bad-ttl', keyTtlSeconds } });
    assert.equal(res.status, 400, `create with ${JSON.stringify(keyTtlSeconds)}`);
    assert.equal(res.body.error, 'invalid_ttl');
  }
  const max = await adminJson('/admin/users', { method: 'POST', body: { label: 'p26-max-ttl', keyTtlSeconds: MAX_KEY_TTL_SECONDS } });
  assert.equal(max.status, 201);
  seenSecrets.add(max.body.rawKey);

  const { userId } = await createUser();
  for (const keyTtlSeconds of [0, -1, 1.5, '60', MAX_KEY_TTL_SECONDS + 1]) {
    const res = await adminJson(`/admin/users/${userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1, keyTtlSeconds } });
    assert.equal(res.status, 400, `replace with ${JSON.stringify(keyTtlSeconds)}`);
    assert.equal(res.body.error, 'invalid_ttl');
  }
  const state = await userState(userId);
  assert.equal(state.user.keyVersion, 1, 'an invalid TTL never mints a key');
  assert.equal(state.keys.length, 1);
});

test('P2.6 2. Admin replace-key with a TTL limits an unlimited key; a later, longer TTL cannot extend it', async () => {
  const { userId } = await createUser();
  const before = Date.now();
  const limited = await adminJson(`/admin/users/${userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 1, keyTtlSeconds: 3600 } });
  assert.equal(limited.status, 200);
  seenSecrets.add(limited.body.rawKey);
  const deadline = Date.parse(limited.body.key.expiresAt);
  assert.ok(deadline >= before + 3600_000 && deadline <= Date.now() + 3600_000);

  const longer = await adminJson(`/admin/users/${userId}/replace-key`, { method: 'POST', body: { expectedKeyVersion: 2, keyTtlSeconds: 7200 } });
  assert.equal(longer.status, 200);
  seenSecrets.add(longer.body.rawKey);
  assert.equal(longer.body.key.expiresAt, limited.body.key.expiresAt, 'never extended');
});

test('P2.6 3. a live Atlas session ends when its key expires; re-auth with that key is refused', async () => {
  const res = await adminFetch('/admin/users', { method: 'POST', body: { label: 'p26-expiring-session', keyTtlSeconds: 2 } });
  assert.equal(res.status, 201);
  const created = await res.json();
  seenSecrets.add(created.rawKey);
  const session = await login(created.rawKey);
  assert.equal(session.status, 302);
  await assertAtlasOpen(session.cookie);
  await new Promise(resolve => setTimeout(resolve, 2500));
  await assertAtlasClosed(session.cookie);
  assert.equal((await login(created.rawKey, session.device)).status, 401);
  const state = await userState(created.user.userId);
  assert.equal(state.keys[0].status, 'expired');
  assert.equal(state.session, null);
});
