import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createManagerHandler } from '../manager/handler.mjs';
import { createNodeBridge, MAX_BODY_BYTES } from '../manager/server.mjs';
import { resolveManagerBackend } from '../manager/backend.mjs';
import { createRemoteAdminStore } from '../manager/remoteStore.mjs';
import { createDomainStore, createMemoryBackend } from '../worker/v2/store.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOST = '127.0.0.1:4176';
const ORIGIN = 'http://127.0.0.1:4176';
const TOKEN = 'test-owner-token-123';

function makeHandler() {
  const store = createDomainStore(createMemoryBackend());
  const handle = createManagerHandler({ store, ownerToken: TOKEN, origin: ORIGIN, host: HOST });
  return { handle, store };
}

function req(url, init = {}) {
  const headers = new Headers(init.headers || {});
  if (!headers.has('host')) headers.set('host', HOST);
  return new Request(ORIGIN + url, { ...init, headers });
}

// A real Node socket for the P2.4-B1 bridge tests below: these exercise
// manager/server.mjs's Host check and bounded body reading, which only exist
// at the Node <-> fetch-Request boundary, not in createManagerHandler itself.
// Listens on an OS-assigned port so parallel test runs never collide.
function startBridgeServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      const hostHeader = `127.0.0.1:${port}`;
      const origin = `http://127.0.0.1:${port}`;
      const ownerToken = 'bridge-test-token';
      const store = createDomainStore(createMemoryBackend());
      const handleManagerRequest = createManagerHandler({ store, ownerToken, origin, host: hostHeader });
      const listener = createNodeBridge({ handleManagerRequest, hostHeader, maxBodyBytes: MAX_BODY_BYTES, origin });
      server.on('request', listener);
      resolve({ server, port, hostHeader, origin, ownerToken });
    });
  });
}

function closeServer(server) {
  return new Promise(resolve => server.close(resolve));
}

// http.request (not fetch) because fetch silently drops a manually set Host
// header on a real network request — exactly the header these tests need to
// control.
function rawRequest({ host, port, path: reqPath, method = 'POST', headers = {}, body }) {
  return new Promise((resolve, reject) => {
    const request = http.request({ host, port, path: reqPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
    });
    request.on('error', reject);
    if (body !== undefined) request.write(body);
    request.end();
  });
}

// --- 15. unavailable outside loopback ---

test('15a. manager server.mjs binds literally to 127.0.0.1, never a wildcard address', () => {
  const source = fs.readFileSync(path.join(root, 'manager', 'server.mjs'), 'utf8');
  assert.match(source, /const HOST = '127\.0\.0\.1'/);
  const listenCall = source.match(/server\.listen\([^)]*\)/)[0];
  assert.match(listenCall, /\bHOST\b/, 'listen() must bind using the HOST constant');
  assert.doesNotMatch(listenCall, /0\.0\.0\.0/, 'listen() call itself must never bind the wildcard address');
});

test('15b. a request with an unexpected Host header is rejected, even for GET /', async () => {
  const { handle } = makeHandler();
  const res = await handle(req('/', { headers: { host: 'evil.example:4176' } }));
  assert.equal(res.status, 403);
});

test('15c. GET / serves the login screen without a token and never embeds user data', async () => {
  const { handle, store } = makeHandler();
  await store.createUser('secret-label-xyz');
  const res = await handle(req('/'));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  const html = await res.text();
  assert.match(html, /id="login-token"[^>]*type="password"/);
  assert.match(html, /id="login-form"[^>]*method="post"/, 'a JS-less submit must never fall back to a GET query');
  assert.ok(!html.includes('secret-label-xyz'), 'the page must not carry user data before sign-in');
});

test('15d. the owner token is never read from or accepted via the URL', async () => {
  const { handle } = makeHandler();
  // The CSP nonce (M-1) differs on every response by design; apart from it the
  // page must be byte-identical.
  const withoutNonce = html => html.replace(/nonce="[^"]+"/g, 'nonce=""');
  const plain = await (await handle(req('/'))).text();
  const withQuery = await (await handle(req('/?token=' + TOKEN))).text();
  assert.equal(withoutNonce(withQuery), withoutNonce(plain), '?token= must not change what GET / returns');
  assert.ok(!withQuery.includes(TOKEN));
  assert.doesNotMatch(plain, /location\.search|URLSearchParams|localStorage\.|sessionStorage\.|document\.cookie/);

  const apiWithQuery = await handle(req('/api/state?token=' + TOKEN));
  assert.equal(apiWithQuery.status, 403, 'a query-string token must not authorize the API');

  const source = fs.readFileSync(path.join(root, 'manager', 'server.mjs'), 'utf8');
  assert.doesNotMatch(source, /\?token=/, 'the startup message must not print a tokenized URL');
});

test('15e. POST /api/login accepts only the right token, from the right Origin, and only via POST', async () => {
  const { handle } = makeHandler();
  const login = (headers, method = 'POST') => handle(req('/api/login', {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    body: method === 'POST' ? '{}' : undefined,
  }));

  assert.equal((await login({ origin: ORIGIN })).status, 403);
  assert.equal((await login({ origin: ORIGIN, 'x-owner-token': 'wrong' })).status, 403);
  assert.equal((await login({ origin: ORIGIN, 'x-owner-token': TOKEN.slice(0, -1) + 'X' })).status, 403);
  const foreign = await login({ origin: 'http://evil.example', 'x-owner-token': TOKEN });
  assert.equal(foreign.status, 403);
  assert.equal((await foreign.json()).error, 'forbidden_origin');

  const ok = await login({ origin: ORIGIN, 'x-owner-token': TOKEN });
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { ok: true });

  assert.equal((await login({ 'x-owner-token': TOKEN }, 'GET')).status, 404, 'login is not a GET route');
});

test('15f. narrow viewports get a card layout that keeps a visible, accessible label for every cell', async () => {
  const { handle } = makeHandler();
  const html = await (await handle(req('/'))).text();
  const media = html.match(/@media \(max-width:760px\)\{([\s\S]*?)\n\}/);
  assert.ok(media, 'a narrow-viewport media query must exist');
  assert.match(media[1], /#rows td::before\{content:attr\(data-label\)/, 'each mobile cell shows its column name');
  assert.match(media[1], /#rows td\.actions\{[^}]*flex-direction:column/, 'actions stack vertically');
  assert.match(media[1], /#login-token\{min-width:0/, 'the token field must not force a wider-than-viewport layout');
  assert.match(html, /<table role="table"/, 'explicit table roles survive display:block');

  const rowTemplate = html.match(/tr\.innerHTML =([\s\S]*?);\n/)[1];
  const cells = rowTemplate.match(/<td [^>]*>/g);
  assert.equal(cells.length, 8);
  for (const cell of cells) {
    assert.match(cell, /role="cell"/);
    assert.match(cell, /data-label="[^"]+"/);
  }
});

// --- 16. CSRF / owner-auth on state-changing endpoints ---

test('16a. POST /api/users without the owner token header is rejected', async () => {
  const { handle } = makeHandler();
  const res = await handle(req('/api/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: ORIGIN },
    body: JSON.stringify({ label: 'x' }),
  }));
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'forbidden_token');
});

test('16b. POST /api/users with a wrong owner token is rejected', async () => {
  const { handle } = makeHandler();
  const res = await handle(req('/api/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-owner-token': 'wrong' },
    body: JSON.stringify({ label: 'x' }),
  }));
  assert.equal(res.status, 403);
});

test('16c. POST /api/users with the right token but a foreign Origin is rejected', async () => {
  const { handle } = makeHandler();
  const res = await handle(req('/api/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'http://evil.example', 'x-owner-token': TOKEN },
    body: JSON.stringify({ label: 'x' }),
  }));
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'forbidden_origin');
});

test('16d. POST /api/users with correct token + correct Origin succeeds, and the raw key never reappears in GET /api/state', async () => {
  const { handle } = makeHandler();
  const createRes = await handle(req('/api/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-owner-token': TOKEN },
    body: JSON.stringify({ label: 'owner-device' }),
  }));
  assert.equal(createRes.status, 200);
  const created = await createRes.json();
  assert.ok(created.rawKey);

  const stateRes = await handle(req('/api/state', { headers: { 'x-owner-token': TOKEN } }));
  const stateText = await stateRes.text();
  assert.ok(!stateText.includes(created.rawKey), 'raw key must never be echoed back by GET /api/state');
  assert.ok(stateText.includes('owner-device'));
});

test('16e. GET /api/state is also owner-token gated (read access is not public)', async () => {
  const { handle } = makeHandler();
  const res = await handle(req('/api/state'));
  assert.equal(res.status, 403);
});

// --- 17. no cookie values or digests in any Manager response (P2.3 leak fix) ---

test('17. local mode: no Manager route returns session/device cookie values, ids or digests', async () => {
  const { handle, store } = makeHandler();
  const api = async (url, body) => {
    const res = await handle(req(url, body === undefined
      ? { headers: { 'x-owner-token': TOKEN } }
      : { method: 'POST', headers: { 'x-owner-token': TOKEN, origin: ORIGIN, 'content-type': 'application/json' }, body: JSON.stringify(body) }));
    return { status: res.status, text: await res.text() };
  };

  const created = await api('/api/users', { label: 'leak-check' });
  const { user, rawKey } = JSON.parse(created.text);
  // In the local store the session id and device id ARE the cookie values.
  const login = await store.authenticate(rawKey, {});
  const cookieValues = [login.sessionId, login.deviceId];
  const responses = [created];
  const stateResponses = [];
  const collect = async (url, body) => { const r = await api(url, body); responses.push(r); return r; };

  stateResponses.push(await collect('/api/state'));
  await collect(`/api/users/${user.userId}/status`, { status: 'disabled' });
  await collect(`/api/users/${user.userId}/status`, { status: 'active' });
  const replaced = await collect(`/api/users/${user.userId}/replace-key`, {});
  const newKey = JSON.parse(replaced.text).rawKey;
  const relogin = await store.authenticate(newKey, { deviceId: login.deviceId });
  cookieValues.push(relogin.sessionId);
  stateResponses.push(await collect('/api/state'));
  await collect(`/api/users/${user.userId}/revoke-session`, {});
  await collect(`/api/users/${user.userId}/reset-device`, {});
  await collect(`/api/users/${user.userId}/revoke-key`, {});
  stateResponses.push(await collect('/api/state'));

  const forbiddenKeys = /"(activeSessionId|sessionId|deviceId|digest)"\s*:/;
  for (const { text } of responses) {
    for (const value of cookieValues) assert.ok(!text.includes(value), 'a session/device cookie value leaked');
    assert.doesNotMatch(text, forbiddenKeys);
    assert.doesNotMatch(text, /\b[0-9a-f]{64}\b/, 'a digest leaked');
    assert.ok(!text.includes(TOKEN), 'the owner token leaked');
  }
  for (const { text } of stateResponses) {
    assert.ok(!text.includes(rawKey) && !text.includes(newKey), 'raw keys appear only in create / replace-key');
  }
  assert.ok(stateResponses[1].text.includes('"lastLoginAt"'));
});

// ---- P2.4-B1: bounded body reading, strict Origin, response headers -------

test('P2.4-B1 8. the Manager Node bridge rejects a body over 4096 bytes with 413, before it reaches the handler', async () => {
  const { server, port, hostHeader, origin, ownerToken } = await startBridgeServer();
  try {
    const body = JSON.stringify({ label: 'x'.repeat(5000) });
    const res = await rawRequest({
      host: '127.0.0.1', port, path: '/api/users', method: 'POST',
      headers: {
        host: hostHeader, origin, 'x-owner-token': ownerToken,
        'content-type': 'application/json', 'content-length': Buffer.byteLength(body),
      },
      body,
    });
    assert.equal(res.status, 413);
    assert.deepEqual(JSON.parse(res.text), { error: 'payload_too_large' });
  } finally {
    await closeServer(server);
  }
});

test('P2.4-B1 9. the Manager Node bridge rejects a mismatched Host before reading any body', async () => {
  const { server, port, origin, ownerToken } = await startBridgeServer();
  try {
    const body = JSON.stringify({ label: 'x' });
    const res = await rawRequest({
      host: '127.0.0.1', port, path: '/api/users', method: 'POST',
      headers: {
        host: 'evil.example:9999', origin, 'x-owner-token': ownerToken,
        'content-type': 'application/json', 'content-length': Buffer.byteLength(body),
      },
      body,
    });
    assert.equal(res.status, 403);
    assert.equal(res.text, 'Forbidden (host)');
  } finally {
    await closeServer(server);
  }
});

test('P2.4-B1 10. POST /api/* without an Origin header is rejected (no exemption for a missing Origin)', async () => {
  const { handle } = makeHandler();
  const res = await handle(req('/api/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-owner-token': TOKEN }, // no origin header at all
    body: JSON.stringify({ label: 'x' }),
  }));
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, 'forbidden_origin');
});

test('P2.4-B1 11. Manager API responses carry Cache-Control: private, no-store and Referrer-Policy: no-referrer', async () => {
  const { handle } = makeHandler();
  const stateRes = await handle(req('/api/state', { headers: { 'x-owner-token': TOKEN } }));
  assert.equal(stateRes.headers.get('cache-control'), 'private, no-store');
  assert.equal(stateRes.headers.get('referrer-policy'), 'no-referrer');

  const createRes = await handle(req('/api/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-owner-token': TOKEN },
    body: JSON.stringify({ label: 'cache-header-check' }),
  }));
  assert.equal(createRes.headers.get('cache-control'), 'private, no-store');
  assert.equal(createRes.headers.get('referrer-policy'), 'no-referrer');

  // Even a denial is a json() API response and must carry the same headers.
  const denied = await handle(req('/api/state'));
  assert.equal(denied.status, 403);
  assert.equal(denied.headers.get('cache-control'), 'private, no-store');
});

// ---- P2.4-B2: Manager → Admin Worker Cloudflare Access service credentials

test('P2.4-B2 17. in access mode, the Manager sends CF-Access-Client-Id/-Secret (never a Bearer admin token) only to the configured HTTPS Admin endpoint', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), headers: { ...init.headers } });
    return new Response(JSON.stringify({ users: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const readFile = (p) => ({ 'id.txt': '0123456789abcdef0123456789abcdef.access', 'secret.txt': '0123456789abcdef'.repeat(4) })[p];
  const backend = resolveManagerBackend(
    { MANAGER_BACKEND: 'access', MANAGER_ADMIN_URL: 'https://admin.example', MANAGER_ADMIN_CLIENT_ID_FILE: 'id.txt', MANAGER_ADMIN_CLIENT_SECRET_FILE: 'secret.txt' },
    { readFile, fetchImpl },
  );
  assert.equal(backend.mode, 'access');
  await backend.store.listUserStates();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://admin.example/admin/users');
  assert.equal(calls[0].headers['cf-access-client-id'], '0123456789abcdef0123456789abcdef.access');
  assert.equal(calls[0].headers['cf-access-client-secret'], '0123456789abcdef'.repeat(4));
  assert.ok(!('authorization' in calls[0].headers), 'access mode must never send the dev-token Bearer header');

  // The endpoint itself must be https — no loopback exception in this mode.
  for (const badUrl of ['http://127.0.0.1:8788', 'http://admin.example', 'ftp://admin.example']) {
    assert.throws(() => resolveManagerBackend(
      { MANAGER_BACKEND: 'access', MANAGER_ADMIN_URL: badUrl, MANAGER_ADMIN_CLIENT_ID_FILE: 'id.txt', MANAGER_ADMIN_CLIENT_SECRET_FILE: 'secret.txt' },
      { readFile, fetchImpl },
    ), /https/);
  }
  for (const missing of [
    { MANAGER_BACKEND: 'access', MANAGER_ADMIN_URL: 'https://admin.example', MANAGER_ADMIN_CLIENT_SECRET_FILE: 'secret.txt' },
    { MANAGER_BACKEND: 'access', MANAGER_ADMIN_URL: 'https://admin.example', MANAGER_ADMIN_CLIENT_ID_FILE: 'id.txt' },
  ]) {
    assert.throws(() => resolveManagerBackend(missing, { readFile, fetchImpl }));
  }
  const badCreds = (id, secret) => () => resolveManagerBackend(
    { MANAGER_BACKEND: 'access', MANAGER_ADMIN_URL: 'https://admin.example', MANAGER_ADMIN_CLIENT_ID_FILE: 'id.txt', MANAGER_ADMIN_CLIENT_SECRET_FILE: 'secret.txt' },
    { readFile: (p) => ({ 'id.txt': id, 'secret.txt': secret })[p], fetchImpl },
  );
  assert.throws(badCreds('not-a-client-id', '0123456789abcdef'.repeat(4)), 'a malformed Client ID must be rejected');
  assert.throws(badCreds('0123456789abcdef0123456789abcdef.access', 'short'), 'a too-short Client Secret must be rejected');
});

test('P2.4-B2 18. Cloudflare Access service credentials never reach the Manager frontend: not in the page, not in any /api/* response, not in the backend label', async () => {
  const CLIENT_ID = '0123456789abcdef0123456789abcdef.access';
  const CLIENT_SECRET = 'fedcba9876543210'.repeat(4);
  const fetchImpl = async () => new Response(JSON.stringify({ users: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
  const readFile = (p) => ({ 'id.txt': CLIENT_ID, 'secret.txt': CLIENT_SECRET })[p];
  const backend = resolveManagerBackend(
    { MANAGER_BACKEND: 'access', MANAGER_ADMIN_URL: 'https://admin.example', MANAGER_ADMIN_CLIENT_ID_FILE: 'id.txt', MANAGER_ADMIN_CLIENT_SECRET_FILE: 'secret.txt' },
    { readFile, fetchImpl },
  );
  assert.ok(!backend.label.includes(CLIENT_ID) && !backend.label.includes(CLIENT_SECRET));

  const ownerToken = 'frontend-check-owner-token';
  const handle = createManagerHandler({ store: backend.store, ownerToken, origin: ORIGIN, host: HOST, backendLabel: backend.label });
  const page = await (await handle(req('/'))).text();
  assert.ok(!page.includes(CLIENT_ID) && !page.includes(CLIENT_SECRET));

  const stateRes = await handle(req('/api/state', { headers: { 'x-owner-token': ownerToken } }));
  const stateText = await stateRes.text();
  assert.ok(!stateText.includes(CLIENT_ID) && !stateText.includes(CLIENT_SECRET));
});

test('P2.4-B2 createRemoteAdminStore: serviceCredentials headers vs. the dev-token Bearer header are mutually exclusive', async () => {
  const seen = [];
  const fetchImpl = async (url, init) => { seen.push({ ...init.headers }); return new Response('{}', { status: 200 }); };
  await createRemoteAdminStore({ baseUrl: 'https://admin.example', token: 'dev-token-value', fetchImpl }).listUserStates();
  assert.equal(seen[0].authorization, 'Bearer dev-token-value');
  assert.ok(!('cf-access-client-id' in seen[0]));

  await createRemoteAdminStore({ baseUrl: 'https://admin.example', serviceCredentials: { clientId: 'cid.access', clientSecret: 'csecret' }, fetchImpl }).listUserStates();
  assert.equal(seen[1]['cf-access-client-id'], 'cid.access');
  assert.equal(seen[1]['cf-access-client-secret'], 'csecret');
  assert.ok(!('authorization' in seen[1]));
});

// ---- P2.4-C H-03: Cloudflare Access Client Secret formats -------------------

test('P2.4-C H-03. access mode accepts both documented Client Secret formats (cfast_ and legacy 64-hex) and nothing else', () => {
  const env = { MANAGER_BACKEND: 'access', MANAGER_ADMIN_URL: 'https://admin.example', MANAGER_ADMIN_CLIENT_ID_FILE: 'id.txt', MANAGER_ADMIN_CLIENT_SECRET_FILE: 'secret.txt' };
  const withSecret = (secret) => resolveManagerBackend(env, {
    readFile: (p) => ({ 'id.txt': '0123456789abcdef0123456789abcdef.access', 'secret.txt': secret })[p],
    fetchImpl: async () => new Response('{}'),
  });
  // Synthetic values in the documented shapes — not real credentials.
  const current = 'cfast_' + 'Ab3'.repeat(13) + 'x' + 'Zz9Yy8Xx'; // 40 + 8 alphanumeric
  const legacy = 'a1b2c3d4e5f60718'.repeat(4);
  for (const ok of [current, legacy, legacy.toUpperCase(), current + '\n']) {
    assert.equal(withSecret(ok).mode, 'access', `should accept ${ok.slice(0, 10)}…`);
  }
  const bad = [
    'cfast_' + 'A'.repeat(47), // one short
    'cfast_' + 'A'.repeat(49), // one long
    'cfast_' + 'A'.repeat(20) + '_' + 'A'.repeat(27), // non-alphanumeric inside
    'CFAST_' + 'A'.repeat(48), // wrong prefix case
    'cfast' + 'A'.repeat(49), // missing underscore
    'a'.repeat(63), // legacy, one short
    'a'.repeat(65), // legacy, one long
    'g'.repeat(64), // 64 but not hex
    'T'.repeat(64), // the old over-broad rule's kind of value
    '',
  ];
  for (const secret of bad) assert.throws(() => withSecret(secret), /Client Secret/, `should reject ${JSON.stringify(secret.slice(0, 12))}`);
});

// ---- P2.5 M-1: Content-Security-Policy on the Manager page ------------------

function parseCsp(header) {
  const directives = new Map();
  for (const part of header.split(';')) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) directives.set(name, sources);
  }
  return directives;
}

async function pageWithNonce(handle) {
  const res = await handle(req('/'));
  const html = await res.text();
  const csp = parseCsp(res.headers.get('content-security-policy') ?? '');
  const nonce = (csp.get('script-src') ?? [])[0]?.match(/^'nonce-(.+)'$/)?.[1];
  return { res, html, csp, nonce };
}

test('P2.5 M-1 1. GET / sends a strict CSP: nothing by default, scripts and styles only by nonce, fetch only to self', async () => {
  const { handle } = makeHandler();
  const { res, csp, nonce } = await pageWithNonce(handle);
  assert.ok(nonce, 'script-src must be a nonce-source');
  assert.deepEqual(Object.fromEntries(csp), {
    'default-src': ["'none'"],
    'script-src': [`'nonce-${nonce}'`],
    'style-src': [`'nonce-${nonce}'`],
    'connect-src': ["'self'"],
    'img-src': ["'self'"],
    'object-src': ["'none'"],
    'base-uri': ["'none'"],
    'form-action': ["'self'"],
    'frame-ancestors': ["'none'"],
  });
  const header = res.headers.get('content-security-policy');
  for (const forbidden of ["'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "'strict-dynamic'", '*', 'http:', 'https:', 'data:', 'blob:']) {
    assert.ok(!header.split(/[\s;]+/).includes(forbidden), `CSP must not contain ${forbidden}`);
  }
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
});

test('P2.5 M-1 2. the nonce is fresh for every page response, unguessable in size, and unrelated to the owner token', async () => {
  const { handle } = makeHandler();
  const seen = new Set();
  for (let i = 0; i < 50; i++) {
    const { nonce } = await pageWithNonce(handle);
    assert.match(nonce, /^[A-Za-z0-9_-]{24}$/, '18 random bytes, base64url');
    assert.ok(!nonce.includes(TOKEN) && !TOKEN.includes(nonce));
    seen.add(nonce);
  }
  assert.equal(seen.size, 50, 'a nonce must never repeat across responses');
});

test('P2.5 M-1 3. every script and style in the page carries this response\'s nonce, and nothing needs an inline exception', async () => {
  const { handle } = makeHandler();
  const { html, nonce } = await pageWithNonce(handle);
  const scripts = html.match(/<script\b[^>]*>/g);
  const styles = html.match(/<style\b[^>]*>/g);
  assert.equal(scripts.length, 1);
  assert.equal(styles.length, 1);
  for (const tag of [...scripts, ...styles]) assert.equal(tag.match(/nonce="([^"]+)"/)?.[1], nonce, `${tag} must carry the response nonce`);
  assert.doesNotMatch(html, /<script\b[^>]*\bsrc=/, 'no external script source');
  assert.doesNotMatch(html, /<link\b/i, 'no external stylesheet or other linked resource');
  // A CSP without 'unsafe-inline' also blocks these, so the page (including
  // the HTML its script builds) must never rely on them.
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i, 'no inline event handler attributes');
  assert.doesNotMatch(html, /\sstyle\s*=/i, 'no inline style attributes');
  assert.doesNotMatch(html, /javascript:/i);
  assert.doesNotMatch(html, /\beval\(|new Function\(|setTimeout\(\s*['"`]|setInterval\(\s*['"`]/, 'nothing that would need unsafe-eval');
});

test('P2.5 M-1 4. the page cannot be rendered without a valid nonce (no silent fallback to an unprotected page)', async () => {
  const { managerPageHtml } = await import('../manager/page.mjs');
  for (const nonce of [undefined, '', 'short', 'has space in it 1234567890', "x'; script-src *; '1234567890"]) {
    assert.throws(() => managerPageHtml({ nonce }), /nonce/);
  }
});

test('P2.5 M-1 5. JSON, Host-denial and not-found responses carry a CSP that allows nothing', async () => {
  const { handle } = makeHandler();
  const responses = [
    await handle(req('/api/state', { headers: { 'x-owner-token': TOKEN } })),
    await handle(req('/api/state')),
    await handle(req('/', { headers: { host: 'evil.example:4176' } })),
    await handle(req('/nope')),
  ];
  assert.deepEqual(responses.map(r => r.status), [200, 403, 403, 404]);
  for (const res of responses) {
    assert.equal(res.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  }
});

test('P2.5 M-1 6. the CSP survives the real Node bridge, and Host/token guards are unchanged there', async () => {
  const { server, port, hostHeader, ownerToken } = await startBridgeServer();
  try {
    const page1 = await rawRequest({ host: '127.0.0.1', port, path: '/', method: 'GET', headers: { host: hostHeader } });
    const page2 = await rawRequest({ host: '127.0.0.1', port, path: '/', method: 'GET', headers: { host: hostHeader } });
    assert.equal(page1.status, 200);
    const nonce1 = parseCsp(page1.headers['content-security-policy']).get('script-src')[0];
    const nonce2 = parseCsp(page2.headers['content-security-policy']).get('script-src')[0];
    assert.match(nonce1, /^'nonce-[A-Za-z0-9_-]{24}'$/);
    assert.notEqual(nonce1, nonce2);
    assert.ok(page1.text.includes(`<script nonce="${nonce1.slice(7, -1)}">`));
    assert.ok(!page1.text.includes(ownerToken), 'the owner token is never in the page');

    const badHost = await rawRequest({ host: '127.0.0.1', port, path: '/', method: 'GET', headers: { host: 'evil.example' } });
    assert.equal(badHost.status, 403);
    const noToken = await rawRequest({ host: '127.0.0.1', port, path: '/api/state', method: 'GET', headers: { host: hostHeader } });
    assert.equal(noToken.status, 403);
    const okState = await rawRequest({ host: '127.0.0.1', port, path: '/api/state', method: 'GET', headers: { host: hostHeader, 'x-owner-token': ownerToken } });
    assert.equal(okState.status, 200);
  } finally {
    await closeServer(server);
  }
});

// ---- P2.6: Access Manager hardening ----------------------------------------

const post = (url, body) => req(url, {
  method: 'POST',
  headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-owner-token': TOKEN },
  body: JSON.stringify(body),
});

test('P2.6 1. a second state-changing call while one runs gets 409 busy; reads and later calls still work', async () => {
  const store = createDomainStore(createMemoryBackend());
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const slowStore = { ...store, async createUser(...args) { await gate; return store.createUser(...args); } };
  const handle = createManagerHandler({ store: slowStore, ownerToken: TOKEN, origin: ORIGIN, host: HOST });

  const first = handle(post('/api/users', { label: 'double-click' }));
  const second = await handle(post('/api/users', { label: 'double-click' }));
  assert.equal(second.status, 409);
  assert.deepEqual(await second.json(), { error: 'busy' });
  const replaceMeanwhile = await handle(post('/api/users/x/replace-key', {}));
  assert.equal(replaceMeanwhile.status, 409, 'replace is guarded by the same lock');
  const read = await handle(req('/api/state', { headers: { 'x-owner-token': TOKEN } }));
  assert.equal(read.status, 200, 'reads are never blocked');

  release();
  assert.equal((await first).status, 200);
  assert.equal((await store.listUsers()).length, 1, 'exactly one user from the double click');
  assert.equal((await handle(post('/api/users', { label: 'after' }))).status, 200, 'the lock is released');
});

test('P2.6 2. the lock is released after a failing call', async () => {
  const store = createDomainStore(createMemoryBackend());
  const failing = { ...store, async createUser() { throw new Error('boom'); } };
  const handle = createManagerHandler({ store: failing, ownerToken: TOKEN, origin: ORIGIN, host: HOST });
  await assert.rejects(handle(post('/api/users', { label: 'x' })));
  const { user } = await store.createUser('still-works');
  assert.equal((await handle(post(`/api/users/${user.userId}/revoke-session`, {}))).status, 404, 'no_active_session, not busy');
});

test('P2.6 3. key lifetime: create and replace pass a valid TTL through, refuse an invalid one, and never extend a deadline', async () => {
  const { MAX_KEY_TTL_SECONDS } = await import('../manager/handler.mjs');
  const { handle, store } = makeHandler();
  for (const keyTtlSeconds of [0, -5, 1.5, '3600', MAX_KEY_TTL_SECONDS + 1]) {
    const res = await handle(post('/api/users', { label: 'bad-ttl', keyTtlSeconds }));
    assert.equal(res.status, 400, JSON.stringify(keyTtlSeconds));
    assert.deepEqual(await res.json(), { error: 'invalid_ttl' });
  }
  assert.equal((await store.listUsers()).length, 0, 'nothing was created');

  const before = Date.now();
  const created = await (await handle(post('/api/users', { label: 'ttl-user', keyTtlSeconds: 3600 }))).json();
  const [key] = await store.getKeysForUser(created.user.userId);
  const deadline = Date.parse(key.expiresAt);
  assert.ok(deadline >= before + 3600_000 && deadline <= Date.now() + 3600_000);

  const unlimited = await (await handle(post('/api/users', { label: 'no-expiry', keyTtlSeconds: null }))).json();
  assert.equal((await store.getKeysForUser(unlimited.user.userId))[0].expiresAt, null);

  const bad = await handle(post(`/api/users/${created.user.userId}/replace-key`, { keyTtlSeconds: -1 }));
  assert.equal(bad.status, 400);
  const longer = await (await handle(post(`/api/users/${created.user.userId}/replace-key`, { keyTtlSeconds: 7200 }))).json();
  assert.equal(longer.key.expiresAt, key.expiresAt, 'a longer TTL cannot extend');
  const limited = await (await handle(post(`/api/users/${unlimited.user.userId}/replace-key`, { keyTtlSeconds: 60 }))).json();
  assert.ok(limited.key.expiresAt, 'a TTL limits a formerly unlimited key');
});

test('P2.6 4. state rows tell users with the same label apart: id, createdAt, key version and dates, session expiry', async () => {
  const { handle } = makeHandler();
  for (let i = 0; i < 2; i++) await handle(post('/api/users', { label: 'same-label' }));
  const { users } = await (await handle(req('/api/state', { headers: { 'x-owner-token': TOKEN } }))).json();
  assert.equal(users.length, 2);
  assert.notEqual(users[0].user.userId, users[1].user.userId);
  for (const row of users) {
    assert.ok(Date.parse(row.user.createdAt), 'user createdAt');
    assert.equal(row.user.keyVersion, 1);
    assert.ok(Date.parse(row.keys[0].createdAt), 'key createdAt');
    assert.ok('version' in row.keys[0] && 'expiresAt' in row.keys[0]);
  }
});

test('P2.6 5. the page offers a key-lifetime choice, a live status region, confirmations naming the target, and no alert()', async () => {
  const { handle } = makeHandler();
  const html = await (await handle(req('/'))).text();
  assert.match(html, /<select id="key-ttl">/);
  for (const value of ['86400', '604800', '2592000', '7776000', '']) assert.ok(html.includes(`<option value="${value}"`), value);
  assert.match(html, /<option value="2592000" selected>/, '30 days is the default');
  assert.match(html, /<p id="status" role="status" aria-live="polite">/);
  assert.match(html, /id="create-keyfor"/);
  assert.doesNotMatch(html, /\balert\(/);
  assert.ok(html.includes("question: verb + ' ' + who(user) + '?'"), 'every action confirms its exact target');
  assert.ok(html.includes('function setLocked(on)'));
  assert.ok(html.includes('same label'));
});

test('P2.6 6. the DO adapter sends keyTtlSeconds on create (same requestId on the retry) and on replace; null sends nothing', async () => {
  const calls = [];
  let failFirst = true;
  const fetchImpl = async (url, init) => {
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ url: String(url), method: init.method, body });
    if (failFirst && init.method === 'POST' && String(url).endsWith('/admin/users')) {
      failFirst = false;
      return Response.json({ error: 'creation_incomplete' }, { status: 503 });
    }
    if (init.method === 'POST' && String(url).endsWith('/admin/users')) {
      return Response.json({ user: { userId: 'u1', label: body.label }, rawKey: 'k', registryState: 'ready' }, { status: 201 });
    }
    if (init.method === 'GET') return Response.json({ user: { userId: 'u1', keyVersion: 3 } });
    return Response.json({ ok: true, rawKey: 'k2', key: { keyId: 'x', status: 'unused', expiresAt: null } });
  };
  const remote = createRemoteAdminStore({ baseUrl: 'https://admin.example.test', token: 'dev', fetchImpl });
  await remote.createUser('ttl', { keyTtlSeconds: 86400 });
  const creates = calls.filter(c => c.method === 'POST' && c.url.endsWith('/admin/users'));
  assert.equal(creates.length, 2);
  assert.equal(creates[0].body.requestId, creates[1].body.requestId, 'one requestId across the retry');
  assert.ok(creates.every(c => c.body.keyTtlSeconds === 86400));

  calls.length = 0;
  await remote.createUser('none');
  assert.equal('keyTtlSeconds' in calls[0].body, false, 'no expiry = no field');

  calls.length = 0;
  await remote.replaceKey('u1', { ttlSeconds: 3600 });
  const replace = calls.find(c => c.url.endsWith('/replace-key'));
  assert.deepEqual(replace.body, { expectedKeyVersion: 3, keyTtlSeconds: 3600 });
  calls.length = 0;
  await remote.replaceKey('u1');
  assert.deepEqual(calls.find(c => c.url.endsWith('/replace-key')).body, { expectedKeyVersion: 3 });
});

// ---- P2.6-R1: mutation safety of the page's runner --------------------------
// The runner below is the exact code the page embeds (manager/mutationRunner.mjs).
// Its api() goes to the real Manager handler on an in-memory store, with the
// same refused/unknown classification as the page; /api/state can be held.

async function runnerHarness({ apiFault } = {}) {
  const { createMutationRunner, parseApiResponse } = await import('../manager/mutationRunner.mjs');
  const { handle, store } = makeHandler();
  const sent = [];
  const locks = [];
  const statuses = [];
  let holdState = null; // a Promise that GET /api/state waits for
  const stateFault = { fail: false }; // GET /api/state unreachable while set
  let users = [];
  // Classified by the page's own parseApiResponse. apiFault(path, { status, text })
  // may return a string (the answer is lost after the server acted) or a
  // replacement { status, text } (what the page receives instead).
  const api = async (path, opts = {}) => {
    const method = opts.method ?? 'GET';
    if (method === 'GET' && holdState) await holdState;
    if (method === 'GET' && stateFault.fail) throw Object.assign(new Error('network_error'), { kind: 'unknown' });
    if (method === 'POST') sent.push({ path, body: JSON.parse(opts.body) });
    const res = await handle(req(path, { method, headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-owner-token': TOKEN }, body: opts.body }));
    let answer = { status: res.status, text: await res.text() };
    if (apiFault && method === 'POST') {
      const fault = apiFault(path, answer);
      if (typeof fault === 'string') throw Object.assign(new Error(fault), { kind: 'unknown' }); // the request DID reach the server
      if (fault) answer = fault;
    }
    return parseApiResponse(answer.status, answer.text);
  };
  const refresh = async () => { users = (await api('/api/state')).users; };
  const runner = createMutationRunner({
    api, refresh,
    setLocked: (on) => locks.push(on),
    setStatus: (kind, text) => statuses.push({ kind, text }),
    explain: (code) => code,
    confirm: () => true,
  });
  const hold = () => { let release; holdState = new Promise(r => { release = r; }); return () => { holdState = null; release(); }; };
  return { runner, store, sent, locks, statuses, hold, refresh, stateFault, users: () => users };
}

const replaceOp = (userId, keyVersion, extra = {}) => ({
  question: 'Replace?', working: 'working', what: 'replace',
  path: `/api/users/${userId}/replace-key`, body: { expectedKeyVersion: keyVersion }, before: { keyVersion },
  reconcileOn: ['version_conflict'], // as the page does for Replace
  done: () => {}, ...extra,
});

test('P2.6-R1 1. the lock is held until the delayed /api/state refresh has finished; attempts meanwhile send nothing', async () => {
  const h = await runnerHarness();
  const { user } = await h.store.createUser('r1-delayed');
  const release = h.hold();
  const first = h.runner.mutate(replaceOp(user.userId, 1));
  assert.deepEqual(await h.runner.mutate(replaceOp(user.userId, 1)), { kind: 'skipped' }, 'second click while the request runs');
  while (h.sent.length === 0) await new Promise(r => setImmediate(r));
  for (let i = 0; i < 5; i++) await new Promise(r => setImmediate(r)); // the replace has answered; refresh is held
  assert.equal(h.runner.locked(), true, 'still locked during the refresh');
  assert.deepEqual(await h.runner.mutate(replaceOp(user.userId, 1)), { kind: 'skipped' }, 'click during the refresh');
  assert.equal(h.locks.at(-1), true, 'controls were never unlocked before the refresh');
  release();
  assert.equal((await first).kind, 'ok');
  assert.equal(h.runner.locked(), false);
  assert.equal(h.locks.at(-1), false, 'unlocked only after the refresh');
  assert.equal(h.sent.length, 1, 'exactly one replace request');
  assert.equal((await h.store.getKeysForUser(user.userId)).length, 2, 'one original key + one replacement, no extra key');
});

test('P2.6-R1 2. two sequential attempts based on the same displayed version never mint an extra key (server CAS: 409 version_conflict → locked for a check)', async () => {
  const h = await runnerHarness();
  const { user } = await h.store.createUser('r1-sequential');
  assert.equal((await h.runner.mutate(replaceOp(user.userId, 1))).kind, 'ok');
  const second = await h.runner.mutate(replaceOp(user.userId, 1)); // stale: the OWNER still saw v1
  assert.deepEqual(second, { kind: 'unknown', error: 'version_conflict' });
  assert.equal(h.runner.locked(), true, 'a Replace conflict is ambiguous: locked until the read-only check');
  assert.ok(await h.runner.reconcile());
  assert.equal(h.runner.acknowledge(), true);
  assert.equal((await h.store.getKeysForUser(user.userId)).length, 2);
  assert.equal((await h.store.getUser(user.userId)).keyVersion, 2);
});

test('P2.6-R1 3. Replace with an unknown outcome (answer lost after the server acted): no retry, locked until a read-only check and an explicit unlock', async () => {
  const h = await runnerHarness({ apiFault: (path) => (path.endsWith('/replace-key') ? 'network_error' : null) });
  const { user } = await h.store.createUser('r1-unknown');
  let described = null;
  const op = replaceOp(user.userId, 1, {
    describe: (before) => {
      const row = h.users().find(r => r.user.userId === user.userId);
      described = { before: before.keyVersion, now: row.user.keyVersion };
      return row.user.keyVersion > before.keyVersion ? 'replacement happened' : 'no replacement';
    },
  });
  const outcome = await h.runner.mutate(op);
  assert.deepEqual(outcome, { kind: 'unknown', error: 'network_error' });
  assert.equal(h.runner.locked(), true, 'stays locked');
  assert.match(h.statuses.at(-1).text, /Result unknown/);
  assert.equal(h.runner.acknowledge(), false, 'cannot unlock before the check');
  for (let i = 0; i < 3; i++) assert.deepEqual(await h.runner.mutate(op), { kind: 'skipped' }, 'never repeated');
  assert.equal(h.sent.length, 1);

  const before = h.sent.length;
  assert.equal(await h.runner.reconcile(), 'replacement happened');
  assert.equal(h.sent.length, before, 'the check sends no mutation');
  assert.deepEqual(described, { before: 1, now: 2 }, 'the check shows the rotation did happen');
  assert.equal(h.runner.locked(), true, 'still locked after the check until the OWNER decides');
  assert.equal(h.runner.acknowledge(), true);
  assert.equal(h.runner.locked(), false);
  assert.equal((await h.store.getKeysForUser(user.userId)).length, 2, 'no automatic second rotation');
});

test('P2.6-R1 4. a 5xx is an unknown outcome; a 4xx is a confirmed refusal; a failed check keeps the lock', async () => {
  const store = createDomainStore(createMemoryBackend());
  const failing = { ...store, async revokeSession() { throw new Error('admin_backend_503'); } };
  const { createMutationRunner, parseApiResponse } = await import('../manager/mutationRunner.mjs');
  const handle = createManagerHandler({ store: failing, ownerToken: TOKEN, origin: ORIGIN, host: HOST });
  const api = async (path, opts = {}) => {
    let res;
    try { res = await handle(req(path, { method: opts.method ?? 'GET', headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-owner-token': TOKEN }, body: opts.body })); }
    catch { res = new Response('{"error":"internal"}', { status: 500 }); } // what the Node bridge answers
    return parseApiResponse(res.status, await res.text());
  };
  let stateFails = false;
  const runner = createMutationRunner({
    api, refresh: async () => { if (stateFails) throw new Error('down'); await api('/api/state'); },
    setLocked: () => {}, setStatus: () => {}, explain: (c) => c, confirm: () => true,
  });
  const { user } = await store.createUser('r1-5xx');
  const login = await store.authenticate((await store.replaceKey(user.userId, { expectedKeyVersion: 1 })).rawKey, {});
  assert.equal(login.ok, true);

  const bad = await runner.mutate({ working: 'w', what: 'ttl', path: `/api/users/${user.userId}/replace-key`, body: { keyTtlSeconds: -1 }, done: () => {} });
  assert.deepEqual(bad, { kind: 'refused', error: 'invalid_ttl' });
  assert.equal(runner.locked(), false);

  const r = await runner.mutate({ working: 'w', what: 'end', path: `/api/users/${user.userId}/revoke-session`, body: {}, done: () => {} });
  assert.equal(r.kind, 'unknown');
  stateFails = true;
  assert.equal(await runner.reconcile(), null, 'the check failed');
  assert.equal(runner.acknowledge(), false, 'no unlock without a successful check');
  stateFails = false;
  assert.ok(await runner.reconcile());
  assert.equal(runner.acknowledge(), true);
});

test('P2.6-R1 5. Create with an unknown outcome is not retried: exactly one user exists', async () => {
  const h = await runnerHarness({ apiFault: (path) => (path === '/api/users' ? 'network_error' : null) });
  const op = { working: 'w', what: 'create', path: '/api/users', body: { label: 'r1-create' }, before: { userIds: [] }, done: () => {}, describe: () => 'checked' };
  assert.equal((await h.runner.mutate(op)).kind, 'unknown');
  assert.deepEqual(await h.runner.mutate(op), { kind: 'skipped' });
  assert.equal((await h.store.listUsers()).length, 1);
});

test('P2.6-R1 6. the Manager honours the version the OWNER saw; an invalid one is refused', async () => {
  const { handle, store } = makeHandler();
  const { user } = await store.createUser('r1-version');
  const stale = await handle(post(`/api/users/${user.userId}/replace-key`, { expectedKeyVersion: 7 }));
  assert.equal(stale.status, 409);
  assert.deepEqual(await stale.json(), { error: 'version_conflict' });
  for (const expectedKeyVersion of [0, -1, 1.5, '1']) {
    const res = await handle(post(`/api/users/${user.userId}/replace-key`, { expectedKeyVersion }));
    assert.equal(res.status, 400, JSON.stringify(expectedKeyVersion));
  }
  assert.equal((await store.getKeysForUser(user.userId)).length, 1, 'nothing was minted');
  assert.equal((await handle(post(`/api/users/${user.userId}/replace-key`, { expectedKeyVersion: 1 }))).status, 200);
});

test('P2.6-R1 7. the page embeds the tested runner verbatim, sends the seen version on Replace, and its script parses', async () => {
  const { createMutationRunner, parseApiResponse } = await import('../manager/mutationRunner.mjs');
  const { handle } = makeHandler();
  const html = await (await handle(req('/'))).text();
  const script = html.slice(html.indexOf('<script nonce')).replace(/^<script[^>]*>/, '').replace(/<\/script>[\s\S]*$/, '');
  assert.ok(script.includes(createMutationRunner.toString()), 'the exact tested source');
  assert.doesNotThrow(() => new Function(script), 'the page script is valid JavaScript');
  assert.ok(script.includes('expectedKeyVersion: before.keyVersion'));
  assert.ok(script.includes("reconcileOn: action === 'replace-key' ? ['version_conflict'] : []"), 'a Replace conflict is treated as unknown');
  assert.ok(script.includes("reconcileOn: ['already_created', 'creation_incomplete']"));
  assert.ok(script.includes(parseApiResponse.toString()), 'the exact tested response parser');
  assert.ok(script.includes('return parseApiResponse(status, text);'));
  assert.match(html, /id="reconcile-check"/);
  assert.match(html, /id="reconcile-ack" disabled/);
  assert.doesNotMatch(script, /setBusy\(false\)/);
});

test('P2.6-R1 8. the DO adapter uses the seen version without reading state first', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), method: init.method, body: init.body ? JSON.parse(init.body) : undefined });
    return Response.json({ error: 'version_conflict' }, { status: 409 });
  };
  const remote = createRemoteAdminStore({ baseUrl: 'https://admin.example.test', token: 'dev', fetchImpl });
  assert.deepEqual(await remote.replaceKey('u1', { expectedKeyVersion: 2 }), { ok: false, error: 'version_conflict' });
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].body, { expectedKeyVersion: 2 });
});

test('P2.6-R1 9. a browser resend of a Replace whose answer was lost: the resend gets 409, the page still locks, and the check shows the rotation happened (found in the browser smoke test)', async () => {
  const { createMutationRunner, parseApiResponse } = await import('../manager/mutationRunner.mjs');
  const { handle, store } = makeHandler();
  const call = (path, opts) => handle(req(path, { method: opts.method ?? 'GET', headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-owner-token': TOKEN }, body: opts.body }));
  const sent = [];
  let resendNext = false;
  // Like Chrome on a reused keep-alive socket closed without an answer: the
  // first POST is carried out, its answer is lost, and the browser resends
  // it on its own. The page only ever sees the resend's answer.
  const api = async (path, opts = {}) => {
    let res = await call(path, opts);
    if (opts.method === 'POST') sent.push(path);
    if (resendNext && opts.method === 'POST') {
      resendNext = false;
      res = await call(path, opts);
      sent.push(path + ' (resent)');
    }
    return parseApiResponse(res.status, await res.text());
  };
  let users = [];
  const runner = createMutationRunner({
    api, refresh: async () => { users = (await api('/api/state')).users; },
    setLocked: () => {}, setStatus: () => {}, explain: (c) => c, confirm: () => true,
  });
  const { user } = await store.createUser('r1-resend');
  resendNext = true;
  const outcome = await runner.mutate(replaceOp(user.userId, 1, {
    describe: (before) => 'v' + before.keyVersion + ' → v' + users.find(r => r.user.userId === user.userId).user.keyVersion,
  }));
  assert.deepEqual(outcome, { kind: 'unknown', error: 'version_conflict' }, 'not presented as "nothing happened"');
  assert.deepEqual(sent, [`/api/users/${user.userId}/replace-key`, `/api/users/${user.userId}/replace-key (resent)`]);
  assert.equal(runner.locked(), true);
  assert.equal((await store.getKeysForUser(user.userId)).length, 2, 'the CAS stopped the resend: exactly one rotation');
  assert.equal(await runner.reconcile(), 'v1 → v2', 'the check reveals the rotation that did happen');
  assert.equal(runner.acknowledge(), true);
});

// ---- P2.6-R2: response integrity and refresh failure -------------------------

// What the page requires of each success (manager/page.mjs validate/isRawKey).
const isKey = (k) => typeof k === 'string' && k.length >= 16 && k.length <= 512 && k.trim() === k;
const pageReplaceOp = (userId, keyVersion, extra = {}) => replaceOp(userId, keyVersion, {
  validate: (r) => r.ok === true && isKey(r.rawKey), ...extra,
});
const pageCreateOp = (label, extra = {}) => ({
  working: 'w', what: 'create', path: '/api/users', body: { label }, before: { userIds: [] },
  reconcileOn: ['already_created', 'creation_incomplete'],
  validate: (r) => isKey(r.rawKey) && !!r.user && typeof r.user.userId === 'string' && typeof r.user.label === 'string',
  describe: () => 'checked', done: () => {}, ...extra,
});

test('P2.6-R2 1. parseApiResponse: only a 2xx JSON object is success; only a 4xx JSON error code is a confirmed refusal; the body never leaks into the error', async () => {
  const { parseApiResponse } = await import('../manager/mutationRunner.mjs');
  const kindOf = (status, text) => { try { parseApiResponse(status, text); return 'ok'; } catch (e) { return e.kind + ':' + e.message; } };
  assert.deepEqual(parseApiResponse(200, '{"ok":true}'), { ok: true });
  assert.deepEqual(parseApiResponse(201, '{"user":{}}'), { user: {} });
  for (const text of ['{"ok":tru', '', 'null', '[]', '"ok"', '42', '<html>', undefined]) {
    assert.equal(kindOf(200, text), 'unknown:bad_response', `200 ${JSON.stringify(text)}`);
  }
  assert.equal(kindOf(409, '{"error":"busy"}'), 'refused:busy');
  assert.equal(kindOf(403, '{"error":"forbidden_token"}'), 'refused:forbidden_token');
  assert.equal(kindOf(409, '{"error":"busy"'), 'unknown:http_409', 'a corrupt 4xx is not a confirmed refusal');
  assert.equal(kindOf(404, ''), 'unknown:http_404');
  assert.equal(kindOf(400, '{"error":"vi2.SECRETSECRETSECRET.x"}'), 'unknown:http_400', 'an odd error value is never echoed');
  assert.equal(kindOf(500, '{"error":"internal"}'), 'unknown:internal');
  assert.equal(kindOf(503, '{"error":"creation_incomplete"}'), 'unknown:creation_incomplete');
  assert.equal(kindOf(302, ''), 'unknown:http_302');
});

test('P2.6-R2 2. HTTP 200 with corrupt JSON on Replace (the server DID rotate): unknown, locked, no retry, the check shows the rotation', async () => {
  const h = await runnerHarness({ apiFault: (path, answer) => (path.endsWith('/replace-key') ? { status: 200, text: answer.text.slice(0, 20) } : null) });
  const { user } = await h.store.createUser('r2-corrupt');
  let shown = 0;
  const op = pageReplaceOp(user.userId, 1, {
    done: () => { shown++; },
    describe: (before) => 'v' + before.keyVersion + ' → v' + h.users().find(r => r.user.userId === user.userId).user.keyVersion,
  });
  assert.deepEqual(await h.runner.mutate(op), { kind: 'unknown', error: 'bad_response' });
  assert.equal(shown, 0, 'nothing was presented as a success');
  assert.equal(h.runner.locked(), true);
  assert.deepEqual(await h.runner.mutate(op), { kind: 'skipped' });
  assert.equal(h.sent.length, 1);
  assert.equal(await h.runner.reconcile(), 'v1 → v2');
  assert.equal(h.runner.acknowledge(), true);
  assert.equal((await h.store.getKeysForUser(user.userId)).length, 2, 'exactly one rotation');
});

test('P2.6-R2 3. HTTP 200/201 without rawKey (Create and Replace): unknown incomplete_response, never shown as done, locked', async () => {
  const strip = (answer) => { const body = JSON.parse(answer.text); delete body.rawKey; return { status: answer.status, text: JSON.stringify(body) }; };
  for (const [label, makeOp, setup] of [
    ['create', (h) => pageCreateOp('r2-nokey', { done: () => { h.shown++; } }), async () => null],
    ['replace', (h, u) => pageReplaceOp(u.userId, 1, { done: () => { h.shown++; } }), async (h) => (await h.store.createUser('r2-nokey-replace')).user],
  ]) {
    for (const status of [200, 201]) {
      const h = await runnerHarness({ apiFault: (path, answer) => (answer.status === 200 && path !== '/api/state' ? strip({ ...answer, status }) : null) });
      h.shown = 0;
      const u = await setup(h);
      const outcome = await h.runner.mutate(makeOp(h, u));
      assert.deepEqual(outcome, { kind: 'unknown', error: 'incomplete_response' }, `${label} ${status}`);
      assert.equal(h.shown, 0, `${label} ${status}: done() never ran`);
      assert.equal(h.runner.locked(), true);
      assert.equal(h.runner.acknowledge(), false, 'no unlock before the check');
    }
  }
});

test('P2.6-R2 4. an exception while displaying the one-time key: unknown display_failed, the key box is cleared, locked; the key is in no status, state or outcome', async () => {
  const h = await runnerHarness();
  const { user } = await h.store.createUser('r2-display');
  let seenKey = null;
  let discarded = 0;
  const op = pageReplaceOp(user.userId, 1, {
    done: (result) => { seenKey = result.rawKey; throw new Error('render failed'); },
    discard: () => { discarded++; },
    describe: () => 'checked',
  });
  const outcome = await h.runner.mutate(op);
  assert.deepEqual(outcome, { kind: 'unknown', error: 'display_failed' });
  assert.ok(isKey(seenKey), 'the key reached done() once');
  assert.equal(discarded, 1, 'whatever was half-shown is cleared');
  assert.equal(h.runner.locked(), true);
  assert.match(h.statuses.at(-1).text, /could not be shown here; it will not be shown again/);
  const everything = JSON.stringify([outcome, h.statuses, h.runner.state(), h.locks]);
  assert.ok(!everything.includes(seenKey), 'the one-time key appears in no status, state or outcome');
  assert.deepEqual(await h.runner.mutate(op), { kind: 'skipped' }, 'no automatic second rotation');
  assert.ok(await h.runner.reconcile());
  assert.equal(h.runner.acknowledge(), true);
  assert.equal((await h.store.getKeysForUser(user.userId)).length, 2);
});

test('P2.6-R2 5. a mutation that succeeded but whose refresh failed keeps everything locked; no second mutation; a failed re-check keeps the lock; a good one allows the explicit unlock', async () => {
  const h = await runnerHarness();
  const { user } = await h.store.createUser('r2-refresh');
  let shown = 0;
  const op = pageReplaceOp(user.userId, 1, { done: () => { shown++; }, describe: (b, reason) => 'reason=' + reason });
  h.stateFault.fail = true;
  const outcome = await h.runner.mutate(op);
  assert.deepEqual(outcome, { kind: 'ok', stale: true });
  assert.equal(shown, 1, 'the one-time key was shown');
  assert.equal(h.runner.locked(), true, 'stale list: locked');
  assert.equal(h.locks.at(-1), true);
  assert.equal(h.runner.state().unresolved.reason, 'refresh_failed');
  assert.match(h.statuses.at(-1).text, /could not be re-read/);

  for (let i = 0; i < 3; i++) assert.deepEqual(await h.runner.mutate(pageReplaceOp(user.userId, 2)), { kind: 'skipped' });
  assert.equal(h.sent.length, 1, 'no second mutation while stale');

  assert.equal(await h.runner.reconcile(), null, 'state still unreachable');
  assert.equal(h.runner.acknowledge(), false, 'no unlock after a failed check');
  assert.equal(h.runner.locked(), true);

  h.stateFault.fail = false;
  assert.equal(await h.runner.reconcile(), 'reason=refresh_failed', 'the safe read-only path, retried');
  assert.equal(h.runner.locked(), true, 'still locked until the OWNER decides');
  assert.equal(h.runner.acknowledge(), true);
  assert.equal(h.runner.locked(), false);
  assert.equal(h.sent.length, 1);
  assert.equal((await h.store.getKeysForUser(user.userId)).length, 2);
});

test('P2.6-R2 6. a refused mutation whose refresh failed is locked too (the list is stale either way)', async () => {
  const h = await runnerHarness();
  const { user } = await h.store.createUser('r2-refused-stale');
  h.stateFault.fail = true;
  const outcome = await h.runner.mutate({ working: 'w', what: 'ttl', path: `/api/users/${user.userId}/replace-key`, body: { keyTtlSeconds: -1 }, done: () => {} });
  assert.deepEqual(outcome, { kind: 'refused', error: 'invalid_ttl', stale: true });
  assert.equal(h.runner.locked(), true);
  h.stateFault.fail = false;
  assert.ok(await h.runner.reconcile());
  assert.equal(h.runner.acknowledge(), true);
});

test('P2.6-R2 7. the page requires rawKey on Create and Replace, clears the key box on a display failure, and treats a bad /api/state as a refresh failure', async () => {
  const { handle } = makeHandler();
  const html = await (await handle(req('/'))).text();
  const script = html.slice(html.indexOf('<script nonce')).replace(/^<script[^>]*>/, '').replace(/<\/script>[\s\S]*$/, '');
  assert.ok(script.includes("validate: (r) => r.ok === true && (action !== 'replace-key' || isRawKey(r.rawKey)),"));
  assert.ok(script.includes("validate: (r) => isRawKey(r.rawKey) && !!r.user && typeof r.user.userId === 'string' && typeof r.user.label === 'string',"));
  assert.equal((script.match(/discard: hideRawKey,/g) || []).length, 2);
  assert.ok(script.includes("if (!isRawKey(rawKey)) throw new Error('no_key');"));
  assert.ok(script.includes("if (!Array.isArray(users)) throw new Error('bad_state');"));
  assert.doesNotMatch(script, /console\.[a-z]+\(|localStorage\.|sessionStorage\.|indexedDB/, 'nothing is logged or stored');
  assert.doesNotMatch(script, /setStatus\([^)]*rawKey/, 'the key never goes into a status');
});
