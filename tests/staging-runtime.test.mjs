// P2.5-S0.1 — both Workers loaded with `env: "staging"` in Wrangler's LOCAL
// runtime (createTestHarness: Miniflare / workerd). No account, no login,
// nothing deployed. Proves at runtime what tests/staging-config.test.mjs
// checks statically: staging fails closed while its secrets are absent, the
// staging Admin reaches only the staging gateway's AccessUser objects, and
// ROUTING_SECRET is the gateway's alone (the objects run in its env).
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';

process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const GATEWAY_WORKER = 'vi-atlas-access-v2-staging';
const ADMIN_WORKER = 'vi-atlas-access-admin-staging';
const ATLAS = 'https://atlas.test';
const ADMIN = 'https://admin.test';
const IP = { 'cf-connecting-ip': '203.0.113.7' };
const SESSION = '__Host-vi2_session';

const servers = [];
after(async () => {
  for (const server of servers) await server.close();
});

async function stagingServer({ gateway = {}, admin = {} } = {}) {
  const server = createTestHarness({
    root,
    workers: [
      { configPath: 'wrangler.v2.jsonc', env: 'staging', ...gateway },
      { configPath: 'wrangler.admin.jsonc', env: 'staging', ...admin },
    ],
  });
  servers.push(server);
  await server.listen();
  return server;
}

const secret = () => randomBytes(32).toString('base64url');
const newUserId = () => randomBytes(16).toString('base64url');
const atlasSample = (() => {
  const css = fs.readFileSync(path.join(root, '.site-dist', 'style.css'), 'utf8');
  return css.slice(Math.floor(css.length / 2), Math.floor(css.length / 2) + 60);
})();

function stubFor(env, userId) {
  return env.ACCESS_USER.get(env.ACCESS_USER.idFromName('user:' + userId));
}

async function settle(promise) {
  try {
    return await promise;
  } catch {
    return { threw: true };
  }
}

test('P2.5-S0.1 runtime: staging Workers load under their staging names with explicit vars and no secrets', async () => {
  const server = await stagingServer();
  const gatewayEnv = await server.getWorker(GATEWAY_WORKER).getEnv();
  const adminEnv = await server.getWorker(ADMIN_WORKER).getEnv();

  assert.equal(gatewayEnv.GATEWAY_ENV, 'production');
  assert.equal(gatewayEnv.GATEWAY_RATE_LIMIT_MODE, 'enforced');
  assert.ok(gatewayEnv.ASSETS && gatewayEnv.ACCESS_USER && gatewayEnv.LOGIN_RATE_LIMITER, 'gateway bindings present');

  assert.equal(adminEnv.ADMIN_ENV, 'production');
  assert.equal(adminEnv.ADMIN_AUTH_MODE, 'cloudflare-access');
  assert.equal(adminEnv.ADMIN_RATE_LIMIT_MODE, 'enforced');
  assert.ok(adminEnv.ACCESS_USER && adminEnv.ACCESS_REGISTRY, 'admin DO bindings present');
  assert.ok(adminEnv.ADMIN_AUTH_RATE_LIMITER && adminEnv.ADMIN_MUTATION_RATE_LIMITER, 'admin rate limiters present');

  // Secrets are never inherited and never in config: absent until set.
  for (const name of ['ROUTING_SECRET', 'RATE_LIMIT_IP_SALT']) assert.equal(gatewayEnv[name], undefined, `gateway ${name}`);
  for (const name of ['ROUTING_SECRET', 'RATE_LIMIT_IP_SALT', 'ADMIN_DEV_TOKEN', 'ADMIN_ACCESS_TEAM_DOMAIN', 'ADMIN_ACCESS_AUD', 'ADMIN_ACCESS_SERVICE_CLIENT_ID']) {
    assert.equal(adminEnv[name], undefined, `admin ${name}`);
  }
});

test('P2.5-S0.1 runtime: with no secrets every path fails closed — no Atlas asset, no session, no Admin API', async () => {
  const server = await stagingServer();
  const gateway = server.getWorker(GATEWAY_WORKER);
  const admin = server.getWorker(ADMIN_WORKER);

  for (const p of ['/', '/style.css', '/index.html']) {
    for (const headers of [{ accept: 'text/html' }, { accept: '*/*', cookie: `${SESSION}=vi2s.forged.value` }]) {
      const res = await gateway.fetch(ATLAS + p, { redirect: 'manual', headers });
      const body = await res.text();
      assert.equal(res.status, 503, `${p} without ROUTING_SECRET`);
      assert.ok(!body.includes(atlasSample), `${p}: no private Atlas content`);
    }
  }

  const login = await gateway.fetch(ATLAS + '/auth/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: ATLAS, 'content-type': 'application/json', ...IP },
    body: JSON.stringify({ key: 'vi2.' + newUserId() + '.tag.secret' }),
  });
  assert.equal(login.status, 503, 'login without RATE_LIMIT_IP_SALT');
  assert.deepEqual(login.headers.getSetCookie(), [], 'no cookie is ever set');

  const forgedJwt = 'eyJhbGciOiJSUzI1NiJ9.eyJ0eXBlIjoiYXBwIn0.c2ln';
  const adminRes = await admin.fetch(ADMIN + '/admin/users', { headers: { 'cf-access-jwt-assertion': forgedJwt, ...IP } });
  assert.equal(adminRes.status, 503, 'Admin API closed');
});

test('P2.5-S0.4 runtime bootstrap: before any secret, /login stays public, nothing private is served, and no Admin mutation runs', async () => {
  const server = await stagingServer();
  const gateway = server.getWorker(GATEWAY_WORKER);
  const admin = server.getWorker(ADMIN_WORKER);

  const loginPage = await gateway.fetch(ATLAS + '/login', { redirect: 'manual', headers: { accept: 'text/html' } });
  assert.equal(loginPage.status, 200, 'GET /login is public by design');
  assert.match(loginPage.headers.get('content-type'), /^text\/html/);
  assert.match(await loginPage.text(), /<form/i);
  assert.deepEqual(loginPage.headers.getSetCookie(), [], 'no cookie from the login page');

  const jwt = { 'cf-access-jwt-assertion': 'eyJhbGciOiJSUzI1NiJ9.eyJ0eXBlIjoiYXBwIn0.c2ln', ...IP };
  const mutations = [
    ['POST', '/admin/users', { label: 'stg-bootstrap' }],
    ['POST', '/admin/recovery/reconcile', {}],
    ['POST', '/admin/users/' + newUserId() + '/replace-key', { expectedKeyVersion: 1 }],
  ];
  for (const [method, p, body] of mutations) {
    const res = await admin.fetch(ADMIN + p, { method, headers: { ...jwt, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    assert.equal(res.status, 503, `${method} ${p} refused without Access config`);
  }
  assert.equal((await admin.fetch(ADMIN + '/admin/recovery', { headers: jwt })).status, 503);
  assert.deepEqual(await admin.listDurableObjectIds('ACCESS_REGISTRY'), [], 'the registry was never touched');
  assert.deepEqual(await gateway.listDurableObjectIds('ACCESS_USER'), [], 'no user object, no key');
});

test('P2.5-S0.1 runtime: staging Admin refuses dev-token even when it is injected; missing Access vars fail closed', async () => {
  const devToken = secret();
  const server = await stagingServer({
    admin: { vars: { ADMIN_AUTH_MODE: 'dev-token' }, secrets: { ADMIN_DEV_TOKEN: devToken, RATE_LIMIT_IP_SALT: secret() } },
  });
  const res = await server.getWorker(ADMIN_WORKER).fetch('http://127.0.0.1/admin/users', { headers: { authorization: 'Bearer ' + devToken, ...IP } });
  assert.equal(res.status, 503, 'ADMIN_ENV=production forbids dev-token mode');

  const accessServer = await stagingServer({ admin: { secrets: { RATE_LIMIT_IP_SALT: secret() } } });
  const accessRes = await accessServer.getWorker(ADMIN_WORKER).fetch(ADMIN + '/admin/users', {
    headers: { 'cf-access-jwt-assertion': 'eyJhbGciOiJSUzI1NiJ9.e30.c2ln', ...IP },
  });
  assert.equal(accessRes.status, 503, 'cloudflare-access without team domain / AUD / Client ID');
});

test('P2.5-S0.1 runtime: ROUTING_SECRET belongs to the staging gateway — an Admin-side copy cannot mint a key', async () => {
  const server = await stagingServer({ admin: { secrets: { ROUTING_SECRET: secret() } } });
  const adminEnv = await server.getWorker(ADMIN_WORKER).getEnv();
  const userId = newUserId();
  const outcome = await settle(stubFor(adminEnv, userId).init(userId, 'stg-no-secret'));
  assert.notEqual(outcome.ok, true, 'AccessUser runs in the gateway env, which has no ROUTING_SECRET');
  // The object may exist (its schema is created on first wake), but no user or key was minted.
  const gatewayEnv = await server.getWorker(GATEWAY_WORKER).getEnv();
  assert.equal(await stubFor(gatewayEnv, userId).getState(), null, 'no user, no key');
});

test('P2.5-S0.1 runtime: the staging Admin binding writes into the staging gateway AccessUser storage, and only a session opens Atlas', async () => {
  const server = await stagingServer({
    gateway: { secrets: { ROUTING_SECRET: secret(), RATE_LIMIT_IP_SALT: secret() } },
    admin: { secrets: { RATE_LIMIT_IP_SALT: secret() } },
  });
  const gateway = server.getWorker(GATEWAY_WORKER);
  const adminEnv = await server.getWorker(ADMIN_WORKER).getEnv();
  const gatewayEnv = await gateway.getEnv();
  assert.equal(adminEnv.ROUTING_SECRET, undefined, 'the Admin Worker needs no ROUTING_SECRET');

  const userId = newUserId();
  const created = await stubFor(adminEnv, userId).init(userId, 'stg-runtime-check');
  assert.equal(created.ok, true);

  const expectedId = gatewayEnv.ACCESS_USER.idFromName('user:' + userId).toString();
  assert.deepEqual(await gateway.listDurableObjectIds('ACCESS_USER'), [expectedId], 'the object lives in the staging gateway namespace');

  const denied = await gateway.fetch(ATLAS + '/style.css', { redirect: 'manual', headers: { accept: '*/*' } });
  assert.equal(denied.status, 401, 'no session: no asset');
  assert.ok(!(await denied.text()).includes(atlasSample));

  const login = await gateway.fetch(ATLAS + '/auth/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: ATLAS, 'content-type': 'application/json', ...IP },
    body: JSON.stringify({ key: created.rawKey }),
  });
  assert.equal(login.status, 302);
  const sessionCookie = login.headers.getSetCookie().map(line => line.split(';')[0]).find(pair => pair.startsWith(SESSION + '='));
  assert.ok(sessionCookie, 'a session cookie is issued');

  const granted = await gateway.fetch(ATLAS + '/style.css', { redirect: 'manual', headers: { accept: '*/*', cookie: sessionCookie } });
  assert.equal(granted.status, 200);
  assert.ok((await granted.text()).includes(atlasSample), 'private Atlas content only with a session');
});
