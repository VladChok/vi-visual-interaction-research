import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleRequest } from '../worker/handler.mjs';
import { createMemoryKv } from '../worker/kv.mjs';
import { MemoryRateLimiter } from '../worker/rateLimit.mjs';
import { sha256Hex, keyRecordKey } from '../worker/auth.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makeEnv() {
  const kv = createMemoryKv();
  const calls = [];
  const env = {
    ACCESS_KV: kv,
    ASSETS: {
      fetch: async (req) => {
        calls.push(req.url);
        return new Response('OK-ASSET', { status: 200, headers: { 'content-type': 'text/html' } });
      },
    },
    AUTH_LOGIN_LIMITER: new MemoryRateLimiter({ limit: 100, windowMs: 60_000 }),
  };
  return { env, calls };
}

async function putKey(kv, raw, overrides = {}) {
  const hash = await sha256Hex(raw);
  await kv.put(keyRecordKey(hash), JSON.stringify({
    label: 'test', status: 'active', createdAt: new Date().toISOString(), expiresAt: null, ...overrides,
  }));
  return hash;
}

function req(url, init = {}) {
  return new Request('http://127.0.0.1' + url, init);
}

function loginRequest(key) {
  return req('/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ key }),
  });
}

async function login(env, raw) {
  const res = await handleRequest(loginRequest(raw), env);
  const setCookie = res.headers.get('set-cookie');
  const match = /vi_session=([^;]+)/.exec(setCookie || '');
  return match ? match[1] : null;
}

test('1. protected path without a session redirects (HTML) or 401s (JSON)', async () => {
  const { env, calls } = makeEnv();

  const htmlRes = await handleRequest(req('/', { headers: { accept: 'text/html' } }), env);
  assert.equal(htmlRes.status, 302);
  assert.equal(htmlRes.headers.get('location'), 'http://127.0.0.1/login');

  const jsonRes = await handleRequest(req('/search-index.json', { headers: { accept: 'application/json' } }), env);
  assert.equal(jsonRes.status, 401);

  assert.equal(calls.length, 0, 'ASSETS.fetch must never be called while unauthenticated');
});

test('2. a correct key creates a session', async () => {
  const { env } = makeEnv();
  await putKey(env.ACCESS_KV, 'good-raw-key');
  const res = await handleRequest(loginRequest('good-raw-key'), env);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'http://127.0.0.1/');
  assert.ok((res.headers.get('set-cookie') || '').includes('vi_session='));
});

test('3. an incorrect key is rejected', async () => {
  const { env } = makeEnv();
  await putKey(env.ACCESS_KV, 'good-raw-key');
  const res = await handleRequest(loginRequest('totally-wrong-key'), env);
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error, 'invalid_key');
});

test('4. a revoked key is rejected', async () => {
  const { env } = makeEnv();
  await putKey(env.ACCESS_KV, 'revoked-raw-key', { status: 'revoked' });
  const res = await handleRequest(loginRequest('revoked-raw-key'), env);
  assert.equal(res.status, 401);
});

test('5. an expired key is rejected', async () => {
  const { env } = makeEnv();
  await putKey(env.ACCESS_KV, 'expired-raw-key', { expiresAt: new Date(Date.now() - 1000).toISOString() });
  const res = await handleRequest(loginRequest('expired-raw-key'), env);
  assert.equal(res.status, 401);
});

test('6. a valid session can reach protected HTML', async () => {
  const { env, calls } = makeEnv();
  await putKey(env.ACCESS_KV, 'good-raw-key');
  const token = await login(env, 'good-raw-key');
  const res = await handleRequest(req('/index.html', { headers: { cookie: `vi_session=${token}`, accept: 'text/html' } }), env);
  assert.equal(res.status, 200);
  assert.equal(calls.length, 1);
});

test('7. a valid session can reach JS/CSS/JSON assets', async () => {
  const { env, calls } = makeEnv();
  await putKey(env.ACCESS_KV, 'good-raw-key');
  const token = await login(env, 'good-raw-key');
  for (const assetPath of ['/app.js', '/style.css', '/search-index.json']) {
    const res = await handleRequest(req(assetPath, { headers: { cookie: `vi_session=${token}` } }), env);
    assert.equal(res.status, 200, assetPath);
  }
  assert.equal(calls.length, 3);
});

test('8. logout invalidates the session', async () => {
  const { env, calls } = makeEnv();
  await putKey(env.ACCESS_KV, 'good-raw-key');
  const token = await login(env, 'good-raw-key');

  const logoutRes = await handleRequest(req('/auth/logout', { method: 'POST', headers: { cookie: `vi_session=${token}` } }), env);
  assert.equal(logoutRes.status, 302);
  assert.equal(logoutRes.headers.get('location'), 'http://127.0.0.1/login');

  const after = await handleRequest(req('/index.html', { headers: { cookie: `vi_session=${token}`, accept: 'text/html' } }), env);
  assert.equal(after.status, 302, 'session must be rejected after logout');
  assert.equal(calls.length, 0, 'ASSETS.fetch must not be reached after logout');
});

test('9. the session cookie carries HttpOnly, Secure, SameSite=Strict and Path=/', async () => {
  const { env } = makeEnv();
  await putKey(env.ACCESS_KV, 'good-raw-key');
  const res = await handleRequest(loginRequest('good-raw-key'), env);
  const setCookie = res.headers.get('set-cookie') || '';
  for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/']) {
    assert.ok(setCookie.includes(flag), `cookie missing ${flag}: ${setCookie}`);
  }
});

test('10a. raw access keys are never persisted in the KV record', async () => {
  const { env } = makeEnv();
  const raw = 'super-secret-raw-value-123';
  await putKey(env.ACCESS_KV, raw);
  const { keys } = await env.ACCESS_KV.list({ prefix: 'key:' });
  for (const { name } of keys) {
    const stored = await env.ACCESS_KV.get(name);
    assert.ok(!stored.includes(raw), 'stored key record must not contain the raw key');
  }
});

test('10b. no literal test raw-key fixture leaks into shipped source files', () => {
  const filesToScan = [
    'worker/handler.mjs', 'worker/auth.mjs', 'worker/cookies.mjs', 'worker/rateLimit.mjs',
    'worker/kv.mjs', 'worker/loginPage.mjs', 'scripts/manage-keys.mjs', 'scripts/serve-worker.mjs',
    'docs/private-access.md', 'wrangler.toml',
  ];
  const forbidden = ['good-raw-key', 'revoked-raw-key', 'expired-raw-key', 'super-secret-raw-value-123'];
  for (const f of filesToScan) {
    const text = fs.readFileSync(path.join(root, f), 'utf8');
    for (const needle of forbidden) assert.ok(!text.includes(needle), `${f} must not contain ${needle}`);
  }
});

test('11a. ASSETS.fetch is only reachable through a validated session (handler-level gate)', async () => {
  const { env, calls } = makeEnv();
  const paths = ['/', '/index.html', '/app.js', '/style.css', '/search-index.json', '/modules/shapes.html'];
  for (const p of paths) {
    await handleRequest(req(p, { headers: { accept: 'text/html' } }), env);
  }
  assert.equal(calls.length, 0, 'no protected path may reach ASSETS.fetch while unauthenticated');
});

test('11b. wrangler.toml declares run_worker_first so the platform cannot pre-empt the gate', () => {
  const toml = fs.readFileSync(path.join(root, 'wrangler.toml'), 'utf8');
  assert.match(toml, /run_worker_first\s*=\s*true/);
  // NOTE: this only asserts our declared config. Whether the Cloudflare
  // platform actually honours it has not been verified against a live
  // deployment in this pass — wrangler was unavailable locally.
});
