import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createDomainStore,
  createMemoryBackend,
  withArtificialDelay,
} from '../worker/v2/store.mjs';
import { handleRequest } from '../worker/v2/handler.mjs';
import { MemoryRateLimiter } from '../worker/rateLimit.mjs';

function newStore(options) {
  return createDomainStore(createMemoryBackend(), options);
}

// --- 1/2. unused key claims exactly once; two concurrent claims → one wins ---

test('1. an unused key claims exactly once', async () => {
  const store = newStore();
  const { rawKey } = await store.createUser('solo');
  const first = await store.authenticate(rawKey, {});
  assert.equal(first.ok, true);
  assert.equal(first.claimed, true);

  // Same raw key, no device cookie this time (simulates a second browser
  // that never saw the first claim's device cookie) — must NOT re-claim.
  const second = await store.authenticate(rawKey, {});
  assert.equal(second.ok, false);
  assert.equal(second.reason, 'device_mismatch');
});

test('2. two concurrent claims on the same unused key → exactly one succeeds', async () => {
  // Artificial delay makes the read/write gap real, proving the Mutex
  // (not incidental non-preemption) is what prevents a double claim.
  const store = createDomainStore(withArtificialDelay(createMemoryBackend(), 15));
  const { rawKey } = await store.createUser('racer');

  const [a, b] = await Promise.all([
    store.authenticate(rawKey, {}),
    store.authenticate(rawKey, {}),
  ]);

  const claims = [a, b].filter(r => r.ok && r.claimed);
  const rejections = [a, b].filter(r => !(r.ok && r.claimed));
  assert.equal(claims.length, 1, 'exactly one concurrent claim must win');
  assert.equal(rejections.length, 1);
});

// --- 3/4. device binding ---

test('3. a second device is rejected after claim', async () => {
  const store = newStore();
  const { rawKey } = await store.createUser('device-test');
  await store.authenticate(rawKey, {});
  const second = await store.authenticate(rawKey, { deviceId: 'some-other-device-id' });
  assert.equal(second.ok, false);
  assert.equal(second.reason, 'device_mismatch');
});

test('4. the same (claimed) device can log in again', async () => {
  const store = newStore();
  const { rawKey } = await store.createUser('device-test-2');
  const claim = await store.authenticate(rawKey, {});
  const repeat = await store.authenticate(rawKey, { deviceId: claim.deviceId });
  assert.equal(repeat.ok, true);
  assert.equal(repeat.claimed, false);
  assert.equal(repeat.deviceId, claim.deviceId);
});

// --- 5/6. session replacement ---

test('5/6. a new login replaces the old session, which becomes immediately invalid', async () => {
  const store = newStore();
  const { rawKey } = await store.createUser('session-swap');
  const first = await store.authenticate(rawKey, {});
  const second = await store.authenticate(rawKey, { deviceId: first.deviceId });

  assert.notEqual(first.sessionId, second.sessionId);
  assert.equal(await store.validateSession(first.sessionId), null, 'old session must be invalid immediately');
  const activeSession = await store.validateSession(second.sessionId);
  assert.ok(activeSession);
  assert.equal(activeSession.sessionId, second.sessionId);
});

// --- 7. revoke session ---

test('7. revoking a session invalidates it', async () => {
  const store = newStore();
  const { rawKey } = await store.createUser('revoke-session-test');
  const { sessionId } = await store.authenticate(rawKey, {});
  await store.revokeSession(sessionId);
  assert.equal(await store.validateSession(sessionId), null);
});

// --- 8. revoke key ---

test('8. revoking a key invalidates current access (key + active session)', async () => {
  const store = newStore();
  const { user, rawKey } = await store.createUser('revoke-key-test');
  const { sessionId } = await store.authenticate(rawKey, {});
  const [key] = await store.getKeysForUser(user.userId);

  await store.revokeKey(key.keyId);

  assert.equal(await store.validateSession(sessionId), null, 'active session must be invalidated too');
  const retry = await store.authenticate(rawKey, {});
  assert.equal(retry.ok, false);
});

// --- 9. reset device ---

test('9. reset device clears binding and session, and allows exactly one new claim', async () => {
  const store = newStore();
  const { user, rawKey } = await store.createUser('reset-device-test');
  const first = await store.authenticate(rawKey, {});

  await store.resetDevice(user.userId);

  assert.equal(await store.getDeviceForUser(user.userId), null);
  assert.equal(await store.validateSession(first.sessionId), null);

  const reclaim = await store.authenticate(rawKey, {});
  assert.equal(reclaim.ok, true);
  assert.equal(reclaim.claimed, true);
  assert.notEqual(reclaim.deviceId, first.deviceId, 'reset must mint a fresh device binding');
});

// --- 10. replacement key ---

test('10. a replacement key invalidates the old key and its session', async () => {
  const store = newStore();
  const { user, rawKey: oldKey } = await store.createUser('replace-test');
  const claim = await store.authenticate(oldKey, {});

  const { rawKey: newKey } = await store.replaceKey(user.userId, { expectedKeyVersion: 1 });

  assert.equal(await store.validateSession(claim.sessionId), null);
  const oldAttempt = await store.authenticate(oldKey, { deviceId: claim.deviceId });
  assert.equal(oldAttempt.ok, false);

  const newClaim = await store.authenticate(newKey, {});
  assert.equal(newClaim.ok, true);
  assert.equal(newClaim.claimed, true);
});

// --- 11. disabled user ---

test('11. a disabled user cannot log in, and loses their active session immediately', async () => {
  const store = newStore();
  const { user, rawKey } = await store.createUser('disable-test');
  const { sessionId } = await store.authenticate(rawKey, {});

  await store.setUserStatus(user.userId, 'disabled');

  assert.equal(await store.validateSession(sessionId), null);
  const retry = await store.authenticate(rawKey, {});
  assert.equal(retry.ok, false);
});

// --- 12. expired key ---

test('12. an expired key is rejected', async () => {
  const store = newStore();
  const { user } = await store.createUser('expiry-test');
  const { rawKey } = await store.replaceKey(user.userId, { ttlSeconds: -10, expectedKeyVersion: 1 }); // already expired
  const result = await store.authenticate(rawKey, {});
  assert.equal(result.ok, false);
});

// --- 13. expired session ---

test('13. an expired session is rejected', async () => {
  const store = newStore({ sessionAbsoluteTtlSeconds: -5 }); // issues already-expired sessions
  const { rawKey } = await store.createUser('session-expiry-test');
  const claim = await store.authenticate(rawKey, {});
  assert.equal(claim.ok, true);
  assert.equal(await store.validateSession(claim.sessionId), null);
});

test('13b. an idle-timed-out session is rejected', async () => {
  const store = newStore({ sessionIdleTtlSeconds: -5 }); // any session is immediately "idle"
  const { rawKey } = await store.createUser('idle-expiry-test');
  const claim = await store.authenticate(rawKey, {});
  assert.equal(await store.validateSession(claim.sessionId), null);
});

// --- 14. no plaintext key persistence ---

test('14. raw keys are never persisted in plaintext in the store', async () => {
  const store = newStore();
  const { rawKey: mintedRaw } = await store.createUser('plaintext-test');
  const { rawKey: replacedRaw } = await store.replaceKey((await store.listUsers())[0].userId, { expectedKeyVersion: 1 });
  const snapshot = await store.snapshot();
  const serialized = JSON.stringify(snapshot);
  assert.ok(!serialized.includes(mintedRaw), 'the original raw key must not appear anywhere in storage');
  assert.ok(!serialized.includes(replacedRaw), 'the replacement raw key must not appear anywhere in storage either');
});

// --- handler-level route tests (session cookie gate + device cookie) ---

function req(url, init = {}) {
  return new Request('http://127.0.0.1' + url, init);
}

function makeEnv(store) {
  const calls = [];
  return {
    env: {
      STORE: store,
      ASSETS: { fetch: async (r) => { calls.push(r.url); return new Response('OK', { status: 200 }); } },
      AUTH_LOGIN_LIMITER: new MemoryRateLimiter({ limit: 100, windowMs: 60_000 }),
    },
    calls,
  };
}

function cookiesFromResponse(res) {
  return res.headers.getSetCookie ? res.headers.getSetCookie() : [res.headers.get('set-cookie')];
}

test('handler: unauthenticated protected request is redirected/401, never reaches ASSETS', async () => {
  const store = newStore();
  const { env, calls } = makeEnv(store);
  const res = await handleRequest(req('/', { headers: { accept: 'text/html' } }), env);
  assert.equal(res.status, 302);
  assert.equal(calls.length, 0);
});

test('handler: login sets both session and device cookies; both are required to log in again as the same device', async () => {
  const store = newStore();
  const { rawKey } = await store.createUser('handler-test');
  const { env, calls } = makeEnv(store);

  const loginRes = await handleRequest(req('/auth/login', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ key: rawKey }),
  }), env);
  assert.equal(loginRes.status, 302);
  const cookies = cookiesFromResponse(loginRes);
  const sessionCookie = cookies.find(c => c.startsWith('vi2_session='));
  const deviceCookie = cookies.find(c => c.startsWith('vi2_device='));
  assert.ok(sessionCookie && deviceCookie);
  for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/']) {
    assert.ok(sessionCookie.includes(flag));
    assert.ok(deviceCookie.includes(flag));
  }

  const cookieHeader = sessionCookie.split(';')[0] + '; ' + deviceCookie.split(';')[0];
  const assetRes = await handleRequest(req('/app.js', { headers: { cookie: cookieHeader } }), env);
  assert.equal(assetRes.status, 200);
  assert.equal(calls.length, 1);
});

test('handler: logout invalidates the session cookie', async () => {
  const store = newStore();
  const { rawKey } = await store.createUser('handler-logout-test');
  const { env } = makeEnv(store);

  const loginRes = await handleRequest(req('/auth/login', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ key: rawKey }),
  }), env);
  const cookies = cookiesFromResponse(loginRes);
  const sessionCookie = cookies.find(c => c.startsWith('vi2_session=')).split(';')[0];

  const logoutRes = await handleRequest(req('/auth/logout', { method: 'POST', headers: { cookie: sessionCookie } }), env);
  assert.equal(logoutRes.status, 302);

  const after = await handleRequest(req('/', { headers: { cookie: sessionCookie, accept: 'text/html' } }), env);
  assert.equal(after.status, 302);
});

// ---- P2.4-C M-06: the local JSON store applies the same no-extension policy

test('M-06 8. local store: replace keeps the exact deadline, keeps unlimited keys unlimited, refuses an expired key, and only lets an explicit TTL shorten', async () => {
  const limited = newStore({ keyTtlSeconds: 3600 });
  const { user, key } = await limited.createUser('local-limited');
  // First replacement, then log in with it; both keys must carry the original deadline.
  const first = await limited.replaceKey(user.userId, { expectedKeyVersion: 1 });
  const login = await limited.authenticate(first.rawKey, {});
  const keys = await limited.getKeysForUser(user.userId);
  assert.ok(keys.every(k => k.expiresAt === key.expiresAt), 'identical deadline, never re-applying the store default as a fresh window');
  assert.equal(login.ok, true);

  // Previous key and session die on the next replacement; the new one keeps the deadline.
  const before = keys.at(-1);
  const next = await limited.replaceKey(user.userId, { expectedKeyVersion: 2 });
  assert.equal(next.key.expiresAt, key.expiresAt);
  assert.equal((await limited.getKeysForUser(user.userId)).find(k => k.keyId === before.keyId).status, 'revoked');
  assert.equal(await limited.validateSession(login.sessionId), null);
  assert.equal((await limited.replaceKey(user.userId, { ttlSeconds: 24 * 3600, expectedKeyVersion: 3 })).key.expiresAt, key.expiresAt, 'a longer explicit TTL is capped');
  assert.ok(new Date((await limited.replaceKey(user.userId, { ttlSeconds: 60, expectedKeyVersion: 4 })).key.expiresAt) < new Date(key.expiresAt), 'a shorter one shortens');

  const unlimited = newStore();
  const u = await unlimited.createUser('local-unlimited');
  assert.equal((await unlimited.replaceKey(u.user.userId, { expectedKeyVersion: 1 })).key.expiresAt, null);

  const brief = newStore({ keyTtlSeconds: 1 });
  const b = await brief.createUser('local-expiring');
  await new Promise(resolve => setTimeout(resolve, 1100));
  assert.deepEqual(await brief.replaceKey(b.user.userId, { expectedKeyVersion: 1 }), { ok: false, reason: 'key_expired' });
  assert.equal((await brief.getKeysForUser(b.user.userId)).length, 1, 'nothing was minted or revoked');
});

// ---- P2.4-C-FINAL F01: local store replaceKey compare-and-swap ---------------

test('F01 1, 3, 6, 7. local store: of five concurrent replacements exactly one wins; one live key keeps the deadline; the previous session dies', async () => {
  const store = newStore({ keyTtlSeconds: 3600 });
  const { user, rawKey, key } = await store.createUser('local-cas');
  const login = await store.authenticate(rawKey, {});
  assert.equal(login.ok, true);
  assert.equal((await store.getUser(user.userId)).keyVersion, 1);

  const results = await Promise.all(Array.from({ length: 5 }, () => store.replaceKey(user.userId, { expectedKeyVersion: 1 })));
  const wins = results.filter(r => r.ok);
  assert.equal(wins.length, 1, 'exactly one replacement succeeds');
  for (const loser of results.filter(r => !r.ok)) assert.equal(loser.reason, 'version_conflict');

  const keys = await store.getKeysForUser(user.userId);
  const live = keys.filter(k => k.status !== 'revoked' && k.status !== 'expired');
  assert.equal(live.length, 1, 'no second active key');
  assert.equal(live[0].expiresAt, key.expiresAt, 'the original deadline is kept');
  assert.equal(await store.validateSession(login.sessionId), null, 'the previous session is revoked');
  assert.deepEqual(await store.authenticate(rawKey, { deviceId: login.deviceId }), { ok: false, reason: 'invalid_key' });
  assert.equal((await store.getUser(user.userId)).keyVersion, 2);
});

test('F01 2. local store: a stale or missing expectedKeyVersion is refused and changes nothing', async () => {
  const store = newStore();
  const { user } = await store.createUser('local-stale');
  assert.equal((await store.replaceKey(user.userId, { expectedKeyVersion: 1 })).ok, true);
  const before = await store.snapshot();
  assert.deepEqual(await store.replaceKey(user.userId, { expectedKeyVersion: 1 }), { ok: false, reason: 'version_conflict' });
  assert.deepEqual(await store.replaceKey(user.userId, { expectedKeyVersion: 3 }), { ok: false, reason: 'version_conflict' });
  assert.deepEqual(await store.replaceKey(user.userId), { ok: false, reason: 'version_required' });
  assert.deepEqual(await store.replaceKey(user.userId, { expectedKeyVersion: '2' }), { ok: false, reason: 'version_required' });
  assert.deepEqual(await store.snapshot(), before, 'no key minted or revoked, no session touched');
});

test('F01 4. local store: an expired key cannot be replaced even with the right version', async () => {
  const store = newStore({ keyTtlSeconds: 1 });
  const { user } = await store.createUser('local-expired-cas');
  await new Promise(resolve => setTimeout(resolve, 1100));
  assert.deepEqual(await store.replaceKey(user.userId, { expectedKeyVersion: 1 }), { ok: false, reason: 'key_expired' });
  assert.equal((await store.getUser(user.userId)).keyVersion, 1);
});

test('F01. local store: a record written before keyVersion existed derives its version from its keys and is never rewritten on read', async () => {
  const backend = createMemoryBackend();
  const store = createDomainStore(backend);
  const { user } = await store.createUser('legacy-record');
  const tables = await backend.read();
  delete tables.users[user.userId].keyVersion; // as written by the pre-F01 store
  await backend.write(tables);

  assert.equal((await store.getUser(user.userId)).keyVersion, 1, 'derived: one key minted so far');
  assert.ok(!('keyVersion' in (await backend.read()).users[user.userId]), 'reading does not write it back');
  assert.deepEqual(await store.replaceKey(user.userId, { expectedKeyVersion: 2 }), { ok: false, reason: 'version_conflict' });
  assert.equal((await store.replaceKey(user.userId, { expectedKeyVersion: 1 })).ok, true);
  assert.equal((await backend.read()).users[user.userId].keyVersion, 2);
});

// ---- P2.6: a session never outlives its key (local store parity) ------------

test('P2.6 local store: a session is capped at its key deadline and dies with the key; unlimited keys keep 12 h', async () => {
  const store = newStore();
  const { rawKey, key } = await store.createUser('local-p26', { keyTtlSeconds: 1 });
  assert.ok(Date.parse(key.createdAt), 'keys record createdAt');
  const login = await store.authenticate(rawKey, {});
  assert.equal(login.ok, true);
  const session = await store.getSession(login.sessionId);
  assert.equal(session.expiresAt, key.expiresAt, 'capped exactly at the key deadline');
  assert.ok(await store.validateSession(login.sessionId));
  await new Promise(resolve => setTimeout(resolve, 1100));
  assert.equal(await store.validateSession(login.sessionId), null);
  assert.equal((await store.authenticate(rawKey, { deviceId: login.deviceId })).ok, false);

  const open = newStore();
  const u = await open.createUser('local-unlimited');
  const before = Date.now();
  const openLogin = await open.authenticate(u.rawKey, {});
  const openSession = await open.getSession(openLogin.sessionId);
  const span = Date.parse(openSession.expiresAt) - before;
  assert.ok(span >= 12 * 3600_000 - 1000 && span <= 12 * 3600_000 + 1000);
});

test('P2.6 local store: a session without a live claimed key is invalid (revoked key, reset device)', async () => {
  const store = newStore();
  const { rawKey, key } = await store.createUser('local-p26-revoke');
  const login = await store.authenticate(rawKey, {});
  await store.revokeKey(key.keyId);
  assert.equal(await store.validateSession(login.sessionId), null);

  const other = await store.createUser('local-p26-reset');
  const otherLogin = await store.authenticate(other.rawKey, {});
  assert.ok(await store.validateSession(otherLogin.sessionId));
  await store.resetDevice(other.user.userId);
  assert.equal(await store.validateSession(otherLogin.sessionId), null);
});
