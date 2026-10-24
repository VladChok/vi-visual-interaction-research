// P2.4-B3 — worker/rateLimit.mjs, the thin adapter over Cloudflare's native
// Workers Rate Limiting binding (M-03). Pure unit tests against a fake
// binding object: no wrangler harness, no Durable Object, no network — the
// adapter's own pass-through/fail-closed logic is what's under test here.
// The real binding's wiring into the Gateway and Admin Worker is covered by
// the P2.4-B3 tests in tests/access-v2-gateway.test.mjs and
// tests/access-v2-admin.test.mjs, using Wrangler's local runtime, which
// already emulates this exact binding (RateLimiterObject) for real.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkRateLimit, hashedIpKey, MIN_IP_SALT_LENGTH } from '../worker/rateLimit.mjs';
import { LOGIN_RATE_LIMIT, LOGIN_RATE_PERIOD_SECONDS } from '../worker/v2/gateway.mjs';
import { ADMIN_AUTH_RATE_LIMIT, ADMIN_MUTATION_RATE_LIMIT, ADMIN_RATE_PERIOD_SECONDS } from '../worker/admin/handler.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SALT = 'a'.repeat(MIN_IP_SALT_LENGTH);

function readJsonc(relPath) {
  const raw = fs.readFileSync(path.join(root, relPath), 'utf8');
  return JSON.parse(raw.replace(/^\s*\/\/.*$/gm, ''));
}

function fakeBinding(impl) {
  return { limit: impl };
}

function reqWithIp(ip) {
  return new Request('https://example.test/', { headers: ip ? { 'cf-connecting-ip': ip } : {} });
}

test('P2.4-B3 mode not "enforced": always allowed, the binding is never touched', async () => {
  let called = false;
  const binding = fakeBinding(async () => { called = true; return { success: false }; });
  for (const mode of [undefined, null, '', 'disabled', 'local', 'Enforced']) {
    const result = await checkRateLimit({ mode, binding, key: 'x', period: 60 });
    assert.deepEqual(result, { allowed: true });
  }
  assert.equal(called, false, 'a non-"enforced" mode must never call the binding at all');
});

test('P2.4-B3 4. enforced + missing/invalid config fails closed as "unconfigured" (production limiter required but absent)', async () => {
  const binding = fakeBinding(async () => ({ success: true }));
  assert.deepEqual(await checkRateLimit({ mode: 'enforced', binding: undefined, key: 'x', period: 60 }), { allowed: false, reason: 'unconfigured' });
  assert.deepEqual(await checkRateLimit({ mode: 'enforced', binding: {}, key: 'x', period: 60 }), { allowed: false, reason: 'unconfigured' });
  assert.deepEqual(await checkRateLimit({ mode: 'enforced', binding, key: null, period: 60 }), { allowed: false, reason: 'unconfigured' });
  assert.deepEqual(await checkRateLimit({ mode: 'enforced', binding, key: '', period: 60 }), { allowed: false, reason: 'unconfigured' });
  assert.deepEqual(await checkRateLimit({ mode: 'enforced', binding, key: 'x', period: 59 }), { allowed: false, reason: 'unconfigured' }, 'only 10 or 60 are valid periods');
});

test('P2.4-B3 5. enforced + the binding call throwing fails closed as "unavailable" (limiter backend failure)', async () => {
  const binding = fakeBinding(async () => { throw new Error('ratelimit backend down'); });
  const result = await checkRateLimit({ mode: 'enforced', binding, key: 'x', period: 60 });
  assert.deepEqual(result, { allowed: false, reason: 'unavailable' });
});

test('P2.4-B3 enforced + a malformed/ambiguous binding response is denied, never treated as a pass', async () => {
  for (const response of [null, undefined, {}, { success: 'true' }, { ok: true }]) {
    const binding = fakeBinding(async () => response);
    const result = await checkRateLimit({ mode: 'enforced', binding, key: 'x', period: 60 });
    assert.equal(result.allowed, false, `an ambiguous response (${JSON.stringify(response)}) must never be treated as success`);
  }
});

test('P2.4-B3 1&2. the binding is called with only { key } — limit/period are fixed by wrangler config, never a per-call override; within limit is allowed; success:false is a 429-shaped denial with Retry-After == the window', async () => {
  const withinLimit = fakeBinding(async (options) => {
    assert.deepEqual(Object.keys(options), ['key'], 'the real binding contract takes only `key` — limit/period live in wrangler config, not the call');
    assert.equal(options.key, 'x');
    return { success: true };
  });
  assert.deepEqual(await checkRateLimit({ mode: 'enforced', binding: withinLimit, key: 'x', period: 60 }), { allowed: true });

  const overLimit = fakeBinding(async () => ({ success: false }));
  const result = await checkRateLimit({ mode: 'enforced', binding: overLimit, key: 'x', period: 60 });
  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'limited');
  assert.equal(result.retryAfterSeconds, 60, 'P2.4-B3 9: Retry-After must be the configured window');

  const tenSecondWindow = fakeBinding(async () => ({ success: false }));
  const r10 = await checkRateLimit({ mode: 'enforced', binding: tenSecondWindow, key: 'x', period: 10 });
  assert.equal(r10.retryAfterSeconds, 10);
});

test('P2.4-B3 2. the JS-side limit/period constants still match wrangler.v2.jsonc / wrangler.admin.jsonc — nothing at runtime keeps these two in sync automatically', () => {
  const gatewayConfig = readJsonc('wrangler.v2.jsonc');
  const loginBinding = gatewayConfig.ratelimits.find(r => r.name === 'LOGIN_RATE_LIMITER');
  assert.ok(loginBinding, 'LOGIN_RATE_LIMITER must be declared in wrangler.v2.jsonc');
  assert.equal(loginBinding.simple.limit, LOGIN_RATE_LIMIT);
  assert.equal(loginBinding.simple.period, LOGIN_RATE_PERIOD_SECONDS);

  const adminConfig = readJsonc('wrangler.admin.jsonc');
  const authBinding = adminConfig.ratelimits.find(r => r.name === 'ADMIN_AUTH_RATE_LIMITER');
  const mutationBinding = adminConfig.ratelimits.find(r => r.name === 'ADMIN_MUTATION_RATE_LIMITER');
  assert.ok(authBinding && mutationBinding, 'both admin rate-limit bindings must be declared in wrangler.admin.jsonc');
  assert.equal(authBinding.simple.limit, ADMIN_AUTH_RATE_LIMIT);
  assert.equal(authBinding.simple.period, ADMIN_RATE_PERIOD_SECONDS);
  assert.equal(mutationBinding.simple.limit, ADMIN_MUTATION_RATE_LIMIT);
  assert.equal(mutationBinding.simple.period, ADMIN_RATE_PERIOD_SECONDS);
});

test('P2.4-B3 hashedIpKey: missing IP or missing/short salt yields no key (fails closed upstream, never a weak key)', async () => {
  assert.equal(await hashedIpKey(reqWithIp(null), SALT, 'login'), null);
  assert.equal(await hashedIpKey(reqWithIp('203.0.113.5'), undefined, 'login'), null);
  assert.equal(await hashedIpKey(reqWithIp('203.0.113.5'), 'short-salt', 'login'), null);
});

test('P2.4-B3 3&10. hashedIpKey is deterministic per (ip, salt, scope), separates scopes, and never carries the raw IP or salt', async () => {
  const req = reqWithIp('203.0.113.5');
  const key1 = await hashedIpKey(req, SALT, 'login');
  const key2 = await hashedIpKey(req, SALT, 'login');
  assert.equal(key1, key2, 'the same caller must land in the same bucket');
  assert.match(key1, /^login:[0-9a-f]{40}$/);

  const adminAuthKey = await hashedIpKey(req, SALT, 'admin_auth');
  assert.notEqual(key1, adminAuthKey, 'different scopes (P2.4-B3 item 3) must never collide in the same keyspace');
  assert.match(adminAuthKey, /^admin_auth:[0-9a-f]{40}$/);

  const differentSalt = await hashedIpKey(req, 'b'.repeat(MIN_IP_SALT_LENGTH), 'login');
  assert.notEqual(key1, differentSalt, 'the salt must actually change the output, not just be accepted and ignored');

  for (const key of [key1, adminAuthKey, differentSalt]) {
    assert.ok(!key.includes('203.0.113.5'), 'the raw IP must never appear in the key');
    assert.ok(!key.includes(SALT), 'the salt must never appear in the key');
  }
});
