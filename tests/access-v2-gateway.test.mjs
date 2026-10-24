// P2.2 — the v0.2 auth gateway (worker/v2/entry.mjs) with Static Assets and
// SQLite Durable Objects, run from wrangler.v2.jsonc in Wrangler's LOCAL
// runtime (createTestHarness: Miniflare / workerd). No account, no login,
// no remote binding, no deploy. Every denial is checked for status AND for
// the absence of private Atlas content in the body.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Local-only run: no usage metrics leave this machine.
process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CONFIG = 'wrangler.v2.jsonc';
const ORIGIN = 'https://atlas.test';
// Fake, test-only value — not a real secret, used nowhere else.
const TEST_ROUTING_SECRET = 'test-only-routing-secret-for-gateway-tests';
const SESSION = '__Host-vi2_session';
const DEVICE = '__Host-vi2_device';

// One private file of every kind the gateway must protect. HTML is requested
// at its canonical URL: Static Assets' default html_handling answers
// /index.html with a 307 to / (after the gate, so still session-only).
const PRIVATE_PATHS = {
  html: '/',
  css: '/style.css',
  js: '/app.js',
  json: '/raw/data/vi-semantics.json',
  svg: '/favicon.svg',
  searchIndex: '/search-index.json',
  markdown: '/raw/cases/arknights.md',
  image: '/assets/layouts/doom.svg',
};

let server;
let worker;
let env;
const privateSamples = {}; // path → a slice from the middle of its real body

before(async () => {
  if (!fs.existsSync(path.join(root, '.site-dist', 'index.html'))) {
    execFileSync(process.execPath, ['scripts/build-site.mjs'], { cwd: root, stdio: 'ignore' });
  }
  for (const p of Object.values(PRIVATE_PATHS)) {
    assert.ok(fs.existsSync(path.join(root, '.site-dist', p === '/' ? 'index.html' : p)), `fixture asset missing: ${p}`);
  }
  await startHarness({ secrets: { ROUTING_SECRET: TEST_ROUTING_SECRET } });

  const owner = await newUser();
  const { cookies } = await login(owner.rawKey);
  for (const p of Object.values(PRIVATE_PATHS)) {
    const res = await get(p, { cookie: cookieHeader(cookies) });
    assert.equal(res.status, 200, p);
    const body = await res.text();
    privateSamples[p] = body.slice(Math.floor(body.length / 2), Math.floor(body.length / 2) + 60);
  }
});

after(async () => {
  await server?.close();
});

async function startHarness(workerOptions) {
  if (!server) {
    server = createTestHarness({ root, workers: [{ configPath: CONFIG, ...workerOptions }] });
    await server.listen();
  } else {
    await server.update({ root, workers: [{ configPath: CONFIG, ...workerOptions }] });
  }
  worker = server.getWorker();
  env = await worker.getEnv();
}

const newUserId = () => randomBytes(16).toString('base64url');
const userStub = (userId) => env.ACCESS_USER.get(env.ACCESS_USER.idFromName('user:' + userId));

async function newUser() {
  const userId = newUserId();
  const created = await userStub(userId).init(userId, 'gateway-test');
  assert.equal(created.ok, true);
  return { userId, rawKey: String(created.rawKey) };
}

function get(p, { cookie, accept = 'text/html', method = 'GET', headers = {} } = {}) {
  return server.fetch(ORIGIN + p, {
    method,
    redirect: 'manual',
    headers: { accept, ...(cookie ? { cookie } : {}), ...headers },
  });
}

async function login(rawKey, { cookie, origin = ORIGIN, body } = {}) {
  const res = await server.fetch(ORIGIN + '/auth/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/json', ...(origin ? { origin } : {}), ...(cookie ? { cookie } : {}) },
    body: body ?? JSON.stringify({ key: rawKey }),
  });
  return { res, cookies: parseSetCookies(res) };
}

function logout(cookie, { origin = ORIGIN } = {}) {
  return server.fetch(ORIGIN + '/auth/logout', {
    method: 'POST',
    redirect: 'manual',
    headers: { ...(origin ? { origin } : {}), ...(cookie ? { cookie } : {}) },
  });
}

function parseSetCookies(res) {
  const out = {};
  for (const line of res.headers.getSetCookie()) {
    const [pair, ...attrs] = line.split(';').map(s => s.trim());
    const idx = pair.indexOf('=');
    out[pair.slice(0, idx)] = { value: pair.slice(idx + 1), attrs, raw: line };
  }
  return out;
}

function cookieHeader(cookies, { session = true, device = true } = {}) {
  return [
    session && cookies[SESSION] ? `${SESSION}=${cookies[SESSION].value}` : null,
    device && cookies[DEVICE] ? `${DEVICE}=${cookies[DEVICE].value}` : null,
  ].filter(Boolean).join('; ');
}

async function loggedIn() {
  const user = await newUser();
  const { res, cookies } = await login(user.rawKey);
  assert.equal(res.status, 302);
  return { ...user, cookies, cookie: cookieHeader(cookies) };
}

// A denial: the expected status, no-store, and none of the private samples.
async function assertDenied(res, statuses = [302, 401]) {
  assert.ok(statuses.includes(res.status), `unexpected status ${res.status}`);
  assert.equal(res.headers.get('cache-control'), 'private, no-store');
  const body = await res.text();
  assert.ok(body.length < 200, 'denial body must be tiny');
  for (const sample of Object.values(privateSamples)) assert.ok(!body.includes(sample), 'private content leaked');
  return body;
}

async function assertGranted(res, p) {
  assert.equal(res.status, 200, p);
  assert.equal(res.headers.get('cache-control'), 'private, no-store');
  assert.ok((await res.text()).includes(privateSamples[p]), `private content of ${p} expected`);
}

test('wrangler.v2.jsonc: Worker first for every request, ASSETS binding, SQLite DO, no public URLs', () => {
  const raw = fs.readFileSync(path.join(root, CONFIG), 'utf8');
  const config = JSON.parse(raw.replace(/^\s*\/\/.*$/gm, ''));
  assert.equal(config.main, './worker/v2/entry.mjs');
  assert.equal(config.assets.directory, './.site-dist');
  assert.equal(config.assets.binding, 'ASSETS');
  assert.equal(config.assets.run_worker_first, true);
  assert.deepEqual(config.exports.AccessUser, { type: 'durable-object', storage: 'sqlite' });
  assert.deepEqual(config.durable_objects.bindings, [{ name: 'ACCESS_USER', class_name: 'AccessUser' }]);
  assert.equal(config.workers_dev, false);
  assert.equal(config.preview_urls, false);
  assert.ok(!('account_id' in config) && !('routes' in config) && !('route' in config), 'no deploy target');
  assert.doesNotMatch(raw, /ROUTING_SECRET\s*"\s*:/, 'the routing secret is never in config');
});

test('1–6. without a session: HTML, CSS, JS, JSON, SVG, search index, Markdown and images are all denied', async () => {
  for (const [kind, p] of Object.entries(PRIVATE_PATHS)) {
    const html = await get(p);
    await assertDenied(html, [302]);
    assert.equal(new URL(html.headers.get('location')).pathname, '/login', kind);
    await assertDenied(await get(p, { accept: '*/*' }), [401]);
    await assertDenied(await get(p, { method: 'HEAD' }), [302]);
  }
  await assertDenied(await get('/'), [302]);
});

test('login page is public, self-contained, and served without any Atlas asset', async () => {
  const res = await get('/login');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'private, no-store');
  const body = await res.text();
  assert.match(body, /id="login-form"/);
  assert.doesNotMatch(body, /<link[^>]+href=|<script[^>]+src=/, 'login page must not need protected assets');
  for (const sample of Object.values(privateSamples)) assert.ok(!body.includes(sample));
  const head = await get('/login', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');
});

test('7. after login every kind of Atlas asset is served; cookies are hardened', async () => {
  const user = await newUser();
  const { res, cookies } = await login(user.rawKey);
  assert.equal(res.status, 302);
  assert.equal(new URL(res.headers.get('location')).pathname, '/');
  for (const name of [SESSION, DEVICE]) {
    const attrs = cookies[name].attrs.map(a => a.toLowerCase());
    for (const required of ['httponly', 'secure', 'samesite=strict', 'path=/']) assert.ok(attrs.includes(required), `${name} ${required}`);
    assert.ok(!attrs.some(a => a.startsWith('domain=')), `${name} must not set Domain`);
  }
  assert.match(cookies[SESSION].value, /^vi2s\./);
  const canonical = await get('/index.html', { cookie: cookieHeader(cookies) });
  assert.equal(canonical.status, 307, 'Static Assets canonicalises /index.html to / — after the gate');
  assert.equal(canonical.headers.get('cache-control'), 'private, no-store');
  for (const p of Object.values(PRIVATE_PATHS)) await assertGranted(await get(p, { cookie: cookieHeader(cookies) }), p);
  const head = await get('/style.css', { method: 'HEAD', cookie: cookieHeader(cookies) });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');
});

test('8. a claimed key cannot be used from a second device', async () => {
  const user = await loggedIn();
  await assertDenied((await login(user.rawKey)).res, [401]);
  await assertDenied((await login(user.rawKey, { cookie: `${DEVICE}=${randomBytes(32).toString('base64url')}` })).res, [401]);
  const sameDevice = await login(user.rawKey, { cookie: cookieHeader(user.cookies, { session: false }) });
  assert.equal(sameDevice.res.status, 302);
});

test('9. a new login replaces the previous session immediately', async () => {
  const user = await loggedIn();
  const second = await login(user.rawKey, { cookie: cookieHeader(user.cookies, { session: false }) });
  await assertDenied(await get('/style.css', { cookie: user.cookie }), [302]);
  await assertGranted(await get('/style.css', { cookie: cookieHeader(second.cookies) }), '/style.css');
});

test('10. revoking the session or the key closes access to assets at once', async () => {
  const bySession = await loggedIn();
  await assertGranted(await get('/app.js', { cookie: bySession.cookie }), '/app.js');
  await userStub(bySession.userId).revokeSession();
  await assertDenied(await get('/app.js', { cookie: bySession.cookie }), [302]);

  const byKey = await loggedIn();
  const state = await userStub(byKey.userId).getState();
  await userStub(byKey.userId).revokeKey(String(state.keys[0].keyId));
  await assertDenied(await get('/search-index.json', { cookie: byKey.cookie, accept: 'application/json' }), [401]);
  await assertDenied((await login(byKey.rawKey, { cookie: cookieHeader(byKey.cookies, { session: false }) })).res, [401]);
});

test('11. logout closes access, clears the session cookie, and needs a session and same Origin', async () => {
  const user = await loggedIn();
  await assertDenied(await logout(user.cookie, { origin: null }), [403]);
  await assertDenied(await logout(user.cookie, { origin: 'https://evil.test' }), [403]);
  await assertDenied(await logout(null), [401]);

  const res = await logout(user.cookie);
  assert.equal(res.status, 302);
  assert.equal(new URL(res.headers.get('location')).pathname, '/login');
  const cleared = parseSetCookies(res)[SESSION];
  assert.equal(cleared.value, '');
  assert.ok(cleared.attrs.includes('Max-Age=0'));
  await assertDenied(await get('/index.html', { cookie: user.cookie }), [302]);
  await assertDenied(await logout(user.cookie), [401]);
});

test('session fixation: a planted session cookie is never adopted', async () => {
  const victim = await newUser();
  const planted = `${SESSION}=vi2s.${newUserId()}.${'A'.repeat(22)}.${'B'.repeat(43)}`;
  const { res, cookies } = await login(victim.rawKey, { cookie: planted });
  assert.equal(res.status, 302);
  assert.notEqual(cookies[SESSION].value, planted.split('=')[1]);
  await assertDenied(await get('/index.html', { cookie: planted }), [302]);
});

test('login: identical answers for every bad key, Origin required, key only from the body', async () => {
  const real = await newUser();
  const [, userId, tag, secret] = real.rawKey.split('.');
  const flip = (s) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
  const candidates = [
    'garbage',
    `vi2.${newUserId()}.${'A'.repeat(22)}.${'B'.repeat(43)}`, // unknown user, bad tag
    `vi2.${userId}.${tag}.${flip(secret)}`, // real user, wrong secret
    `vi2.${userId}.${flip(tag)}.${secret}`, // real user, bad tag
  ];
  const bodies = [];
  for (const key of candidates) bodies.push(await assertDenied((await login(key)).res, [401]));
  assert.equal(new Set(bodies).size, 1, 'no oracle between unknown user, bad tag and wrong secret');

  await assertDenied((await login(real.rawKey, { origin: null })).res, [403]);
  await assertDenied((await login(real.rawKey, { origin: 'https://evil.test' })).res, [403]);
  const viaQuery = await server.fetch(`${ORIGIN}/auth/login?key=${encodeURIComponent(real.rawKey)}`, {
    method: 'POST', redirect: 'manual', headers: { origin: ORIGIN },
  });
  await assertDenied(viaQuery, [401]);
  // 5000 bytes exceeds MAX_LOGIN_BODY_BYTES (4096): rejected as oversized
  // before it is ever parsed, not folded into the generic invalid-key 401.
  await assertDenied((await login(null, { body: 'x'.repeat(5000) })).res, [413]);
  assert.equal((await login(real.rawKey)).res.status, 302, 'the untouched key still claims afterwards');
});

test('P2.4-B1 1&5. a login body over 4096 bytes is rejected with 413 before the key is read; the real key still works afterwards', async () => {
  const user = await newUser();
  const res = (await login(user.rawKey + 'x'.repeat(5000))).res;
  assert.equal(res.status, 413);
  assert.equal(res.headers.get('cache-control'), 'private, no-store');
  assert.equal(await res.text(), JSON.stringify({ error: 'payload_too_large' }));
  assert.equal((await login(user.rawKey)).res.status, 302, 'the real key still claims afterwards');
});

test('P2.4-B1 2-4. a chunked login body (no Content-Length), or one with a Content-Length that understates the real size, is still bounded — and reading stops once the limit is exceeded', async () => {
  const { handleGatewayRequest } = await import('../worker/v2/gateway.mjs');
  let authCalled = false;
  const testEnv = {
    ACCESS_USER: {
      idFromName: () => ({}),
      get: () => ({ authenticate: async () => { authCalled = true; return { ok: false, reason: 'invalid_key' }; } }),
    },
    ROUTING_SECRET: 'r'.repeat(32),
  };

  function trackedStream(totalBytes, chunkSize = 4096) {
    const state = { sent: 0, cancelled: false };
    const stream = new ReadableStream({
      pull(controller) {
        if (state.sent >= totalBytes) { controller.close(); return; }
        const size = Math.min(chunkSize, totalBytes - state.sent);
        controller.enqueue(new Uint8Array(size).fill(65));
        state.sent += size;
      },
      cancel() { state.cancelled = true; },
    });
    return { stream, state };
  }

  // No Content-Length at all — a streamed/chunked body.
  const chunked = trackedStream(1_000_000);
  const chunkedRes = await handleGatewayRequest(new Request(ORIGIN + '/auth/login', {
    method: 'POST',
    duplex: 'half',
    headers: { origin: ORIGIN, 'content-type': 'application/json' },
    body: chunked.stream,
  }), testEnv);
  assert.equal(chunkedRes.status, 413);
  await chunkedRes.text();
  assert.ok(chunked.state.sent < 50_000, `chunked body kept being read past the limit (${chunked.state.sent} bytes)`);
  assert.ok(chunked.state.cancelled, 'the oversized chunked stream was never cancelled');

  // A declared Content-Length well under the limit that lies about the real size.
  const lying = trackedStream(1_000_000);
  const lyingRes = await handleGatewayRequest(new Request(ORIGIN + '/auth/login', {
    method: 'POST',
    duplex: 'half',
    headers: { origin: ORIGIN, 'content-type': 'application/json', 'content-length': '10' },
    body: lying.stream,
  }), testEnv);
  assert.equal(lyingRes.status, 413);
  await lyingRes.text();
  assert.ok(lying.state.sent < 50_000, `understated-Content-Length body kept being read past the limit (${lying.state.sent} bytes)`);
  assert.ok(lying.state.cancelled, 'the understated-length stream was never cancelled');

  assert.equal(authCalled, false, 'an oversized body must never reach store.authenticate()');
});

test('15. tampering with the user identifier in the session cookie gives no access', async () => {
  const a = await loggedIn();
  const b = await newUser();
  const [, aUser, aTag, aSecret] = a.cookies[SESSION].value.split('.');
  const [, bUser, bTag] = b.rawKey.split('.');
  const forged = [
    `vi2s.${bUser}.${aTag}.${aSecret}`, // other user, mismatching tag
    `vi2s.${bUser}.${bTag}.${aSecret}`, // other user with their valid tag, A's secret
    `vi2s.${newUserId()}.${aTag}.${aSecret}`, // invented user
    `vi2s.${aUser}.${aTag}.${'C'.repeat(43)}`, // right user, guessed secret
    a.rawKey, // an access key is not a session
  ];
  for (const token of forged) {
    await assertDenied(await get('/index.html', { cookie: `${SESSION}=${token}` }), [302]);
  }
  await assertDenied(await get('/index.html', { cookie: cookieHeader(a.cookies, { session: false }) }), [302]);
  await assertGranted(await get('/', { cookie: a.cookie }), '/');
});

test('16. query strings, odd paths and unsupported methods do not bypass the gate', async () => {
  const user = await loggedIn();
  const token = user.cookies[SESSION].value;
  const tricks = [
    '/index.html?x=1', `/index.html?${SESSION}=${encodeURIComponent(token)}`, `/?session=${encodeURIComponent(token)}`,
    '/login/../index.html', '/%2e%2e/index.html', '//index.html', '/index.html/', '/./style.css',
    '/LOGIN', '/login/', '/login/index.html', '/auth/login/../../style.css', '/Style.css', '/style.css%00',
    '/auth/logout/../app.js', '/raw/../search-index.json',
  ];
  for (const p of tricks) await assertDenied(await get(p), [302]);

  for (const method of ['PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
    for (const p of ['/', '/style.css', '/login', '/auth/login']) {
      const res = await get(p, { method, cookie: user.cookie });
      await assertDenied(res, [405]);
      assert.ok(res.headers.get('allow'));
    }
  }
  await assertDenied(await get('/auth/login'), [405]);
  await assertDenied(await get('/auth/logout', { cookie: user.cookie }), [405]);
  await assertDenied(await get('/index.html', { method: 'POST', cookie: user.cookie }), [405]);
});

test('14. no-store on 200, 302, 304, 401, 403, 404 and 405; protected content needs a session even when cached', async () => {
  const user = await loggedIn();
  const first = await get('/style.css', { cookie: user.cookie });
  assert.equal(first.status, 200);
  const etag = first.headers.get('etag');
  await first.text();
  assert.ok(etag, 'assets carry an ETag');

  const revalidated = await get('/style.css', { cookie: user.cookie, headers: { 'if-none-match': etag } });
  assert.equal(revalidated.status, 304);
  assert.equal(revalidated.headers.get('cache-control'), 'private, no-store');
  await assertDenied(await get('/style.css', { headers: { 'if-none-match': etag } }), [302]);

  const missing = await get('/no-such-page.html', { cookie: user.cookie });
  assert.equal(missing.status, 404);
  assert.equal(missing.headers.get('cache-control'), 'private, no-store');

  const notAssets = ['/wrangler.v2.jsonc', '/worker/v2/entry.mjs', '/package.json', '/.local-dev/access-v2-store.local.json'];
  for (const p of notAssets) assert.equal((await get(p, { cookie: user.cookie })).status, 404, `${p} must not be an asset`);

  for (const res of [await get('/'), await get('/x', { accept: '*/*' }), await logout(user.cookie, { origin: null }), await get('/', { method: 'PUT' })]) {
    assert.equal(res.headers.get('cache-control'), 'private, no-store');
    assert.match(res.headers.get('vary') || '', /cookie/i);
  }
});

test('13a. missing or failing Durable Object binding: 503, and ASSETS is never touched', async () => {
  const { handleGatewayRequest } = await import('../worker/v2/gateway.mjs');
  let assetCalls = 0;
  const ASSETS = { fetch: async () => { assetCalls++; return new Response('PRIVATE'); } };
  const user = await loggedIn(); // a real, well-formed session cookie
  const throwingNamespace = {
    idFromName: () => ({}),
    get: () => ({ validateSession: async () => { throw new Error('do down'); }, authenticate: async () => { throw new Error('do down'); } }),
  };
  const envs = [
    { ASSETS, ROUTING_SECRET: TEST_ROUTING_SECRET },
    { ASSETS, ROUTING_SECRET: TEST_ROUTING_SECRET, ACCESS_USER: throwingNamespace },
  ];
  for (const testEnv of envs) {
    const res = await handleGatewayRequest(new Request(ORIGIN + '/style.css', { headers: { cookie: user.cookie } }), testEnv);
    assert.equal(res.status, 503);
    assert.equal(res.headers.get('cache-control'), 'private, no-store');
    assert.equal(await res.text(), JSON.stringify({ error: 'unavailable' }));
  }
  assert.equal(assetCalls, 0);
});

// The tests below reconfigure the harness, so they run last.

test('12. an expired (idle) session closes access', async () => {
  await startHarness({ secrets: { ROUTING_SECRET: TEST_ROUTING_SECRET }, vars: { SESSION_IDLE_TTL_SECONDS: '1' } });
  const user = await loggedIn();
  await assertGranted(await get('/', { cookie: user.cookie }), '/');
  await new Promise(resolve => setTimeout(resolve, 2200));
  await assertDenied(await get('/index.html', { cookie: user.cookie }), [302]);
});

test('13. storage faults fail closed with a generic 503 and no assets', async () => {
  await startHarness({ secrets: { ROUTING_SECRET: TEST_ROUTING_SECRET } });
  const user = await loggedIn();
  await assertGranted(await get('/', { cookie: user.cookie }), '/');

  const sql = await worker.getDurableObjectStorage('ACCESS_USER', { name: 'user:' + user.userId });
  await sql.exec("UPDATE meta SET v = '999' WHERE k = 'schema_version'");
  for (const p of Object.values(PRIVATE_PATHS)) {
    const body = await assertDenied(await get(p, { cookie: user.cookie }), [503]);
    assert.equal(body, JSON.stringify({ error: 'unavailable' }));
  }
  await assertDenied((await login(user.rawKey, { cookie: cookieHeader(user.cookies, { session: false }) })).res, [503]);

  // Missing routing secret: the gate cannot verify anything, so it denies.
  const other = await loggedIn();
  await startHarness({ secrets: {} });
  await assertDenied(await get('/index.html', { cookie: other.cookie }), [503]);
  await assertDenied((await login(other.rawKey)).res, [503]);
  assert.equal((await get('/login')).status, 200, 'the login page itself needs no storage');
});
