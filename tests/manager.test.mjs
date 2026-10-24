import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createManagerHandler } from '../manager/handler.mjs';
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
  const plain = await (await handle(req('/'))).text();
  const withQuery = await (await handle(req('/?token=' + TOKEN))).text();
  assert.equal(withQuery, plain, '?token= must not change what GET / returns');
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
