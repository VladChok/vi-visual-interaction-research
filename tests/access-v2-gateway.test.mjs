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
// Fake, test-only value — not a real secret, used nowhere else.
const TEST_RATE_LIMIT_SALT = 'test-only-rate-limit-salt-for-gateway-tests-0';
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

test('O1-P01: internal documents published before the guest manifest are 404 even with a session; without one still 302/401', async () => {
  // URLs the pre-O1 build published (the P2.5/P2.6 S1 upload included them).
  const formerlyPublished = [
    '/read/docs/VI-ATLAS-P2.6-ACCESS-HARDENING.html', '/raw/docs/VI-ATLAS-P2.6-ACCESS-HARDENING.md',
    '/read/docs/VI-ATLAS-P2.5-FINAL-VALIDATION.html', '/raw/docs/VI-ATLAS-P2.5-R1-ROTATION-RESULT.md',
    '/read/docs/private-access-v2.html', '/raw/docs/private-access.md',
    '/read/docs/atlas-prototype-report.html', '/read/site/README.html', '/raw/README.md',
    '/raw/schemas/cases.schema.json', '/assets/manifest.json', '/raw/docs/provenance.md',
  ];
  const user = await loggedIn();
  for (const p of formerlyPublished) {
    for (const accept of ['text/html', '*/*']) {
      const res = await get(p, { cookie: user.cookie, accept });
      assert.equal(res.status, 404, `${p} must not be served`);
      assert.equal(res.headers.get('cache-control'), 'private, no-store');
      assert.ok((await res.text()).length < 200, `${p}: no content in the 404`);
    }
    await assertDenied(await get(p), [302]);
    await assertDenied(await get(p, { accept: '*/*' }), [401]);
  }
  await assertGranted(await get('/raw/cases/arknights.md', { cookie: user.cookie }), '/raw/cases/arknights.md');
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

// ---- P2.6: security headers -------------------------------------------------

function assertHardened(res, label, { csp } = {}) {
  const h = (name) => res.headers.get(name);
  if (csp !== undefined) assert.equal(h('content-security-policy'), csp, `${label}: CSP`);
  assert.equal(h('x-frame-options'), 'DENY', `${label}: x-frame-options`);
  assert.equal(h('cross-origin-opener-policy'), 'same-origin', `${label}: COOP`);
  assert.equal(h('cross-origin-resource-policy'), 'same-origin', `${label}: CORP`);
  assert.match(h('permissions-policy') || '', /camera=\(\).*microphone=\(\).*geolocation=\(\)/, `${label}: permissions-policy`);
  assert.equal(h('strict-transport-security'), 'max-age=31536000', `${label}: HSTS, without includeSubDomains/preload`);
  assert.equal(h('x-content-type-options'), 'nosniff', `${label}: nosniff`);
  assert.equal(h('referrer-policy'), 'no-referrer', `${label}: referrer-policy`);
}

test('P2.6 1. every Atlas response — granted, denied, missing, refused — carries the strict Atlas CSP and the hardening headers', async () => {
  const { ATLAS_CSP } = await import('../worker/v2/gateway.mjs');
  for (const directive of ["default-src 'self'", "script-src 'self'", "style-src-elem 'self'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'"]) {
    assert.ok(ATLAS_CSP.split('; ').includes(directive), directive);
  }
  assert.doesNotMatch(ATLAS_CSP, /script-src[^;]*'unsafe-(inline|eval)'/, 'scripts never inline or eval');
  assert.doesNotMatch(ATLAS_CSP, /https?:|\*|data:/, 'no third-party, wildcard or data: sources');

  const user = await loggedIn();
  for (const p of Object.values(PRIVATE_PATHS)) {
    const res = await get(p, { cookie: user.cookie });
    assertHardened(res, p, { csp: ATLAS_CSP });
    await assertGranted(res, p);
  }
  const responses = {
    'denied html': await get('/'),
    'denied asset': await get('/style.css', { accept: '*/*' }),
    'missing': await get('/no-such-page.html', { cookie: user.cookie }),
    'method': await get('/', { method: 'PUT', cookie: user.cookie }),
    'bad login': (await login('vi2.not.a.key')).res,
    'logout without origin': await logout(user.cookie, { origin: null }),
  };
  for (const [label, res] of Object.entries(responses)) {
    assertHardened(res, label, { csp: ATLAS_CSP });
    await res.text();
  }
});

test('P2.6 2. the login page gets its own nonce CSP: no inline code without the nonce, fresh on every response, matching the HTML', async () => {
  const nonces = new Set();
  for (let i = 0; i < 3; i++) {
    const res = await get('/login');
    assert.equal(res.status, 200);
    const csp = res.headers.get('content-security-policy');
    assertHardened(res, '/login');
    const match = csp.match(/script-src 'nonce-([A-Za-z0-9+/_=-]+)'/);
    assert.ok(match, 'script-src is nonce-only');
    const nonce = match[1];
    assert.ok(csp.includes(`style-src 'nonce-${nonce}'`), 'style-src uses the same nonce');
    for (const directive of ["default-src 'none'", "connect-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"]) {
      assert.ok(csp.split('; ').includes(directive), directive);
    }
    assert.doesNotMatch(csp, /'unsafe-inline'|'unsafe-eval'|'self' 'nonce|script-src 'self'/);
    const body = await res.text();
    assert.equal((body.match(/<(script|style) nonce="([^"]+)">/g) || []).length, 2, 'both inline blocks carry a nonce');
    assert.equal(new Set([...body.matchAll(/ nonce="([^"]+)"/g)].map(m => m[1])).size, 1);
    assert.ok(body.includes(` nonce="${nonce}"`), 'the HTML nonce is the header nonce');
    assert.doesNotMatch(body, /<(script|style)>/, 'no inline block without a nonce');
    nonces.add(nonce);
  }
  assert.equal(nonces.size, 3, 'a new nonce per response');
  const head = await get('/login', { method: 'HEAD' });
  assert.match(head.headers.get('content-security-policy'), /'nonce-/);
});

test('P2.6 3. an Atlas response can never pick the login nonce policy', async () => {
  const { handleGatewayRequest, ATLAS_CSP } = await import('../worker/v2/gateway.mjs');
  // An asset that arrives with its own (even nonce) policy is overwritten.
  const user = await loggedIn();
  const ASSETS = { fetch: async () => new Response('ok', { headers: { 'content-security-policy': "script-src 'nonce-abc' 'unsafe-inline'" } }) };
  const asset = await handleGatewayRequest(new Request(ORIGIN + '/style.css', { headers: { cookie: user.cookie } }), { ...env, ASSETS });
  assert.equal(asset.status, 200);
  assert.equal(asset.headers.get('content-security-policy'), ATLAS_CSP);
});

test('P2.6-R1 runbook S2: anonymous HEAD /style.css (curl -I, Accept */*) → 401; HTML navigation → 302 /login; /login → 200 nonce CSP; hardened every time', async () => {
  const { ATLAS_CSP } = await import('../worker/v2/gateway.mjs');
  const head = await get('/style.css', { method: 'HEAD', accept: '*/*' });
  assert.equal(head.status, 401);
  assertHardened(head, 'HEAD /style.css', { csp: ATLAS_CSP });
  assert.equal(await head.text(), '');

  const headNoAccept = await server.fetch(ORIGIN + '/style.css', { method: 'HEAD', redirect: 'manual' });
  assert.equal(headNoAccept.status, 401, 'no Accept header at all is not HTML either');

  for (const p of ['/', '/style.css', '/modules/color.html']) {
    const nav = await get(p, { accept: 'text/html,application/xhtml+xml,*/*;q=0.8' });
    assert.equal(nav.status, 302, p);
    assert.equal(nav.headers.get('location'), ORIGIN + '/login');
    assertHardened(nav, 'GET ' + p, { csp: ATLAS_CSP });
    await assertDenied(nav, [302]);
  }

  const login = await get('/login');
  assert.equal(login.status, 200);
  assert.match(login.headers.get('content-security-policy'), /^default-src 'none'; script-src 'nonce-[^']+'; style-src 'nonce-[^']+'/);
  assertHardened(login, 'GET /login');
  await login.text();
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

function loginAttempt(key, { origin = ORIGIN, ip } = {}) {
  return server.fetch(ORIGIN + '/auth/login', {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'content-type': 'application/json',
      ...(origin ? { origin } : {}),
      ...(ip ? { 'cf-connecting-ip': ip } : {}),
    },
    body: JSON.stringify({ key }),
  });
}

test('P2.4-B3 4&5. gateway: GATEWAY_RATE_LIMIT_MODE=enforced with a missing rate-limit binding, or one whose call throws, fails closed — never falls through to the key check', async () => {
  const { handleGatewayRequest } = await import('../worker/v2/gateway.mjs');
  const baseEnv = {
    ACCESS_USER: { idFromName: () => ({}), get: () => ({ authenticate: async () => { throw new Error('must not be reached'); } }) },
    ROUTING_SECRET: TEST_ROUTING_SECRET,
    GATEWAY_RATE_LIMIT_MODE: 'enforced',
    RATE_LIMIT_IP_SALT: TEST_RATE_LIMIT_SALT,
  };
  const req = () => new Request(ORIGIN + '/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: ORIGIN, 'cf-connecting-ip': '203.0.113.9' },
    body: JSON.stringify({ key: 'irrelevant' }),
  });

  const missingBinding = await handleGatewayRequest(req(), baseEnv);
  assert.equal(missingBinding.status, 503);
  assert.equal(missingBinding.headers.get('cache-control'), 'private, no-store');
  assert.equal(await missingBinding.text(), JSON.stringify({ error: 'unavailable' }));

  const throwingBinding = await handleGatewayRequest(req(), { ...baseEnv, LOGIN_RATE_LIMITER: { limit: async () => { throw new Error('ratelimit backend down'); } } });
  assert.equal(throwingBinding.status, 503);
  assert.equal(await throwingBinding.text(), JSON.stringify({ error: 'unavailable' }));
});

test('P2.4-B3 production enforcement: GATEWAY_ENV=production cannot run with rate limiting left off, nor with it enforced but unconfigured', async () => {
  const { handleGatewayRequest } = await import('../worker/v2/gateway.mjs');
  const workingBinding = { limit: async () => ({ success: true }) };
  const baseEnv = {
    ACCESS_USER: { idFromName: () => ({}), get: () => ({ authenticate: async () => { throw new Error('must not be reached') } }) },
    ROUTING_SECRET: TEST_ROUTING_SECRET,
    GATEWAY_ENV: 'production',
  };
  const req = () => new Request(ORIGIN + '/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: ORIGIN, 'cf-connecting-ip': '203.0.113.9' },
    body: JSON.stringify({ key: 'irrelevant' }),
  });

  // Production with the mode left unset (local dev's default) is rejected —
  // "disabled" rate limiting is not a valid production configuration.
  for (const mode of [undefined, 'disabled', 'local']) {
    const res = await handleGatewayRequest(req(), { ...baseEnv, GATEWAY_RATE_LIMIT_MODE: mode, LOGIN_RATE_LIMITER: workingBinding, RATE_LIMIT_IP_SALT: TEST_RATE_LIMIT_SALT });
    assert.equal(res.status, 503, `GATEWAY_RATE_LIMIT_MODE=${mode} must not be accepted in production, even with a working binding`);
    assert.equal(await res.text(), JSON.stringify({ error: 'unavailable' }));
  }

  // Production with the mode correctly "enforced" but no binding configured
  // is also rejected — enforced-but-unconfigured is still a config error.
  const noBinding = await handleGatewayRequest(req(), { ...baseEnv, GATEWAY_RATE_LIMIT_MODE: 'enforced', RATE_LIMIT_IP_SALT: TEST_RATE_LIMIT_SALT });
  assert.equal(noBinding.status, 503);

  // A correctly enforced + configured production setup is unaffected: the
  // request must actually reach the key check — so this one call needs a
  // non-throwing DO stub, unlike baseEnv's (which exists specifically to
  // prove the DO is never touched in the rejected cases above).
  const reachableEnv = { ...baseEnv, ACCESS_USER: { idFromName: () => ({}), get: () => ({ authenticate: async () => ({ ok: false }) }) } };
  const working = await handleGatewayRequest(req(), { ...reachableEnv, GATEWAY_RATE_LIMIT_MODE: 'enforced', LOGIN_RATE_LIMITER: workingBinding, RATE_LIMIT_IP_SALT: TEST_RATE_LIMIT_SALT });
  assert.equal(working.status, 401, 'within the (satisfied) limit, the request reaches the normal key check');
});

test('P2.4-B3 1,2,6,7,9,10,11. login rate limiting: unenforced mode is unaffected; enforced mode allows up to the limit per IP, 429s beyond it with Retry-After, never leaks the salt/IP, and the session gate is untouched', async () => {
  // Mode unset (every earlier test in this file ran this way): identical to
  // P2.4-B1/B2 behavior, proving existing local development needs no change.
  await startHarness({ secrets: { ROUTING_SECRET: TEST_ROUTING_SECRET } });
  const unaffected = await newUser();
  assert.equal((await login(unaffected.rawKey)).res.status, 302);

  await startHarness({
    secrets: { ROUTING_SECRET: TEST_ROUTING_SECRET, RATE_LIMIT_IP_SALT: TEST_RATE_LIMIT_SALT },
    vars: { GATEWAY_RATE_LIMIT_MODE: 'enforced' },
  });

  const ip = '203.0.113.9';
  // LOGIN_RATE_LIMIT = 10 per 60s (worker/v2/gateway.mjs): the first 10
  // attempts from this IP must still reach the key check (401, wrong key) —
  // rate limiting must never substitute for, or short-circuit, that check.
  for (let i = 0; i < 10; i++) {
    const res = await loginAttempt('definitely-wrong-key', { ip });
    assert.equal(res.status, 401, `attempt ${i + 1} must still reach the key check, not be rate-limited yet`);
  }
  const limited = await loginAttempt('definitely-wrong-key', { ip });
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get('retry-after'), '60');
  assert.equal(limited.headers.get('cache-control'), 'private, no-store');
  const limitedBody = await limited.text();
  assert.equal(limitedBody, JSON.stringify({ error: 'rate_limited' }));
  assert.ok(!limitedBody.includes(TEST_RATE_LIMIT_SALT) && !limitedBody.includes(ip), 'no secret or IP must ever appear in a rate-limit response');

  // A legitimate login from the SAME (now-limited) IP is also denied — the
  // limiter gates the endpoint, not just wrong keys.
  const legit = await newUser();
  assert.equal((await loginAttempt(legit.rawKey, { ip })).status, 429);

  // A different source IP is an entirely different bucket.
  const otherIp = '198.51.100.7';
  const fromOtherIp = await loginAttempt('definitely-wrong-key', { ip: otherIp });
  assert.equal(fromOtherIp.status, 401, 'a different source IP must not share the limited bucket');

  // The session gate itself is completely unaffected by any of this: an
  // unauthenticated GET for a protected asset still redirects to /login.
  await assertDenied(await get('/style.css'), [302]);
});
