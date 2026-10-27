// P2.1 — the SQLite-backed AccessUser Durable Object, exercised in the LOCAL
// Wrangler runtime (Miniflare / workerd) via wrangler's createTestHarness.
// No Cloudflare account, login, remote binding or deploy is involved.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Local-only run: no usage metrics leave this machine.
process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CONFIG = 'tests/do/wrangler.test.jsonc';
// Fake, test-only value — not a real secret, used nowhere else.
const TEST_ROUTING_SECRET = 'test-only-routing-secret-not-used-anywhere-else';
const MINUTE = 60_000;

let server;
let worker;

before(async () => {
  server = createTestHarness({ root, workers: [{ configPath: CONFIG, secrets: { ROUTING_SECRET: TEST_ROUTING_SECRET } }] });
  await server.listen();
  worker = server.getWorker();
});

after(async () => {
  await server?.close();
});

const newUserId = () => randomBytes(16).toString('base64url');
const otherDeviceToken = () => randomBytes(32).toString('base64url');

// A stub-like object: each method call is one RPC to the user's object,
// relayed through the test Worker's POST /call (tests/do/worker.mjs).
function stubFor(binding, userId) {
  return new Proxy({}, {
    get(_, method) {
      if (typeof method !== 'string' || method === 'then') return undefined;
      return async (...args) => {
        const res = await worker.fetch('http://test.local/call', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ binding, userId, method, args }),
        });
        const body = await res.json();
        if (body.error !== undefined) throw new Error(body.error);
        return body.value;
      };
    },
  });
}

const storageFor = (binding, userId) => worker.getDurableObjectStorage(binding, { name: 'user:' + userId });

async function createUser(binding = 'USER', options) {
  const userId = newUserId();
  const stub = stubFor(binding, userId);
  const created = await stub.init(userId, 'test-user', ...(options ? [options] : []));
  assert.equal(created.ok, true);
  return { userId, stub, rawKey: created.rawKey, created };
}

async function count(binding, userId, query, ...bindings) {
  const sql = await storageFor(binding, userId);
  return (await sql.exec(query, ...bindings))[0].n;
}

test('SQLite schema initialises on first use; re-init never mints a second key', async () => {
  const { userId, stub, created } = await createUser();
  assert.match(created.rawKey, /^vi2\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/);
  assert.equal(created.user.userId, userId);
  assert.equal(created.key.status, 'unused');

  const sql = await storageFor('USER', userId);
  const tables = (await sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")).map(r => r.name);
  for (const table of ['device', 'key', 'meta', 'session', 'user']) assert.ok(tables.includes(table), table);
  assert.equal((await sql.exec("SELECT v FROM meta WHERE k = 'schema_version'"))[0].v, '1');

  assert.deepEqual(await stub.init(userId, 'again'), { ok: false, reason: 'already_initialized' });
  assert.equal(await count('USER', userId, 'SELECT COUNT(*) AS n FROM key'), 1);

  const foreign = await stubFor('USER', newUserId()).init(userId, 'wrong object');
  assert.deepEqual(foreign, { ok: false, reason: 'routing_mismatch' });
});

test('concurrent claim: 20 parallel logins with one unused key → exactly one winner', async () => {
  const { userId, stub, rawKey } = await createUser();
  const results = await Promise.all(Array.from({ length: 20 }, () => stub.authenticate(rawKey, null)));
  const winners = results.filter(r => r.ok);
  assert.equal(winners.length, 1);
  assert.equal(winners[0].claimed, true);
  for (const loser of results.filter(r => !r.ok)) assert.equal(loser.reason, 'device_mismatch');

  assert.equal(await count('USER', userId, 'SELECT COUNT(*) AS n FROM device'), 1);
  assert.equal(await count('USER', userId, "SELECT COUNT(*) AS n FROM session WHERE status = 'active'"), 1);
  assert.equal(await count('USER', userId, "SELECT COUNT(*) AS n FROM key WHERE status = 'claimed'"), 1);
});

test('one claimed device: other or missing device tokens are rejected, the bound one logs in', async () => {
  const { stub, rawKey } = await createUser();
  const claim = await stub.authenticate(rawKey, null);
  assert.equal(claim.ok, true);

  assert.deepEqual(await stub.authenticate(rawKey, otherDeviceToken()), { ok: false, reason: 'device_mismatch' });
  assert.deepEqual(await stub.authenticate(rawKey, null), { ok: false, reason: 'device_mismatch' });
  assert.deepEqual(await stub.authenticate(rawKey, 'not-a-device-token'), { ok: false, reason: 'device_mismatch' });

  const again = await stub.authenticate(rawKey, claim.deviceToken);
  assert.equal(again.ok, true);
  assert.equal(again.claimed, false);
});

test('session replacement: a new login makes the previous session invalid immediately', async () => {
  const { userId, stub, rawKey } = await createUser();
  const first = await stub.authenticate(rawKey, null);
  assert.ok(await stub.validateSession(first.sessionToken));

  const second = await stub.authenticate(rawKey, first.deviceToken);
  assert.equal(await stub.validateSession(first.sessionToken), null);
  assert.ok(await stub.validateSession(second.sessionToken));

  assert.equal(await count('USER', userId, "SELECT COUNT(*) AS n FROM session WHERE status = 'active'"), 1);
  assert.equal(await count('USER', userId, "SELECT COUNT(*) AS n FROM session WHERE status = 'replaced'"), 1);
});

test('revoked session denies access at once; a revoked key cannot log in again', async () => {
  const { stub, rawKey } = await createUser();
  const login = await stub.authenticate(rawKey, null);
  assert.ok(await stub.validateSession(login.sessionToken));

  assert.deepEqual(await stub.revokeSession(), { ok: true });
  assert.equal(await stub.validateSession(login.sessionToken), null);

  const relogin = await stub.authenticate(rawKey, login.deviceToken);
  assert.equal(relogin.ok, true);
  const { keys } = await stub.getState();
  assert.deepEqual(await stub.revokeKey(keys[0].keyId), { ok: true });
  assert.equal(await stub.validateSession(relogin.sessionToken), null);
  assert.deepEqual(await stub.authenticate(rawKey, login.deviceToken), { ok: false, reason: 'invalid_key' });
  assert.deepEqual(await stub.revokeKey(keys[0].keyId), { ok: false });
});

test('logout ends only that session', async () => {
  const { stub, rawKey } = await createUser();
  const login = await stub.authenticate(rawKey, null);
  assert.deepEqual(await stub.logout(login.sessionToken), { ok: true });
  assert.equal(await stub.validateSession(login.sessionToken), null);
  assert.deepEqual(await stub.logout(login.sessionToken), { ok: false });
  assert.equal((await stub.authenticate(rawKey, login.deviceToken)).ok, true);
});

test('Durable Object restart: claim, device and session survive eviction; in-memory state does not', async () => {
  const { userId, stub, rawKey } = await createUser('CLOCKED_USER');
  const login = await stub.authenticate(rawKey, null);
  assert.equal(await stub.advanceClock(1000), 1000);

  await worker.evictDurableObject('CLOCKED_USER', { name: 'user:' + userId });

  const restarted = stubFor('CLOCKED_USER', userId);
  assert.equal(await restarted.advanceClock(0), 0, 'a fresh instance must have been started');
  assert.ok(await restarted.validateSession(login.sessionToken));
  const state = await restarted.getState();
  assert.equal(state.keys[0].status, 'claimed');
  assert.ok(state.device);
  assert.deepEqual(await restarted.authenticate(rawKey, otherDeviceToken()), { ok: false, reason: 'device_mismatch' });
  assert.equal((await restarted.authenticate(rawKey, login.deviceToken)).ok, true);
});

test('expired key is rejected and marked expired', async () => {
  const { userId, stub, rawKey } = await createUser('CLOCKED_USER', { keyTtlSeconds: 60 });
  await stub.advanceClock(61_000);
  assert.deepEqual(await stub.authenticate(rawKey, null), { ok: false, reason: 'invalid_key' });
  assert.equal(await count('CLOCKED_USER', userId, "SELECT COUNT(*) AS n FROM key WHERE status = 'expired'"), 1);
});

test('sessions expire on idle timeout and on absolute lifetime', async () => {
  const idle = await createUser('CLOCKED_USER');
  const idleLogin = await idle.stub.authenticate(idle.rawKey, null);
  await idle.stub.advanceClock(29 * MINUTE);
  assert.ok(await idle.stub.validateSession(idleLogin.sessionToken), 'still within idle window');
  await idle.stub.advanceClock(31 * MINUTE);
  assert.equal(await idle.stub.validateSession(idleLogin.sessionToken), null);
  assert.equal(await count('CLOCKED_USER', idle.userId, "SELECT COUNT(*) AS n FROM session WHERE status = 'expired'"), 1);

  const busy = await createUser('CLOCKED_USER');
  const busyLogin = await busy.stub.authenticate(busy.rawKey, null);
  for (let elapsed = 0; elapsed < 12 * 60 * MINUTE - 25 * MINUTE; elapsed += 25 * MINUTE) {
    await busy.stub.advanceClock(25 * MINUTE);
    assert.ok(await busy.stub.validateSession(busyLogin.sessionToken), 'activity keeps it alive until the absolute limit');
  }
  await busy.stub.advanceClock(25 * MINUTE);
  assert.equal(await busy.stub.validateSession(busyLogin.sessionToken), null);
});

test('disabled user loses the session at once and cannot log in; re-enabling restores login', async () => {
  const { stub, rawKey } = await createUser();
  const login = await stub.authenticate(rawKey, null);
  const disabled = await stub.setStatus('disabled');
  assert.equal(disabled.ok, true);
  assert.equal(disabled.user.status, 'disabled');
  assert.equal(await stub.validateSession(login.sessionToken), null);
  assert.deepEqual(await stub.authenticate(rawKey, login.deviceToken), { ok: false, reason: 'invalid_key' });

  assert.equal((await stub.setStatus('active')).ok, true);
  assert.equal((await stub.authenticate(rawKey, login.deviceToken)).ok, true);
  assert.deepEqual(await stub.setStatus('superuser'), { ok: false, reason: 'invalid_status' });
});

test('reset device clears binding and session and allows exactly one new claim', async () => {
  const { stub, rawKey } = await createUser();
  const first = await stub.authenticate(rawKey, null);
  assert.deepEqual(await stub.resetDevice(), { ok: true });
  assert.equal(await stub.validateSession(first.sessionToken), null);

  const results = await Promise.all(Array.from({ length: 5 }, () => stub.authenticate(rawKey, otherDeviceToken())));
  const winners = results.filter(r => r.ok);
  assert.equal(winners.length, 1);
  assert.equal(winners[0].claimed, true);
  assert.deepEqual(await stub.authenticate(rawKey, first.deviceToken), { ok: false, reason: 'device_mismatch' });
});

test('replace key is compare-and-swap: one of several concurrent replaces wins, the old key and session die', async () => {
  const { stub, rawKey } = await createUser();
  const login = await stub.authenticate(rawKey, null);
  const results = await Promise.all(Array.from({ length: 5 }, () => stub.replaceKey({ expectedKeyVersion: 1 })));
  const winners = results.filter(r => r.ok);
  assert.equal(winners.length, 1);
  for (const loser of results.filter(r => !r.ok)) assert.equal(loser.reason, 'version_conflict');

  assert.equal(await stub.validateSession(login.sessionToken), null);
  assert.deepEqual(await stub.authenticate(rawKey, login.deviceToken), { ok: false, reason: 'invalid_key' });
  const fresh = await stub.authenticate(winners[0].rawKey, login.deviceToken);
  assert.equal(fresh.ok, true);
  assert.equal(fresh.claimed, true);
  assert.equal((await stub.getState()).user.keyVersion, 2);
  assert.deepEqual(await stub.replaceKey({}), { ok: false, reason: 'version_required' });
});

test('invalid input and uninitialised objects are denied without errors', async () => {
  const a = await createUser();
  const b = await createUser();
  const [prefix, userId, tag, secret] = a.rawKey.split('.');
  const flip = (s) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
  const denied = { ok: false, reason: 'invalid_key' };

  for (const bad of ['', 'garbage', null, 42, a.rawKey + 'x', [prefix, userId, flip(tag), secret].join('.'), [prefix, userId, tag, flip(secret)].join('.')]) {
    assert.deepEqual(await a.stub.authenticate(bad, null), denied);
  }
  assert.deepEqual(await b.stub.authenticate(a.rawKey, null), denied, "another user's key is rejected by this object");
  assert.equal(await a.stub.validateSession('vi2s.garbage'), null);
  assert.equal(await a.stub.validateSession(a.rawKey), null, 'an access key is not a session token');

  const empty = stubFor('USER', newUserId());
  assert.deepEqual(await empty.authenticate(a.rawKey, null), denied);
  assert.equal(await empty.validateSession('vi2s.x'), null);
  assert.equal(await empty.getState(), null);
  assert.deepEqual(await stubFor('USER', newUserId()).init('not-an-id', 'x'), { ok: false, reason: 'invalid_user_id' });
  assert.deepEqual(await a.stub.replaceKey({ expectedKeyVersion: 1, ttlSeconds: -5 }), { ok: false, reason: 'invalid_ttl' });
});

test('corrupted state fails closed with a generic error', async () => {
  const STORAGE_ERROR = /storage_unavailable/;

  // Schema from the future / unreadable: every call denies, also after a restart.
  const future = await createUser();
  const login = await future.stub.authenticate(future.rawKey, null);
  await (await storageFor('USER', future.userId)).exec("UPDATE meta SET v = '999' WHERE k = 'schema_version'");
  await assert.rejects(future.stub.validateSession(login.sessionToken), STORAGE_ERROR);
  await assert.rejects(future.stub.authenticate(future.rawKey, login.deviceToken), STORAGE_ERROR);
  await assert.rejects(future.stub.getState(), STORAGE_ERROR);
  await worker.evictDurableObject('USER', { name: 'user:' + future.userId });
  await assert.rejects(stubFor('USER', future.userId).validateSession(login.sessionToken), STORAGE_ERROR);

  // Broken invariant: two live keys for one user.
  const twoKeys = await createUser();
  await (await storageFor('USER', twoKeys.userId)).exec(
    "INSERT INTO key (key_id, version, digest, status, claimed_at, expires_at, created_at) VALUES ('injected', 9, ?, 'unused', NULL, NULL, 0)",
    'f'.repeat(64),
  );
  await assert.rejects(twoKeys.stub.authenticate(twoKeys.rawKey, null), STORAGE_ERROR);

  // Missing table.
  const dropped = await createUser();
  const droppedLogin = await dropped.stub.authenticate(dropped.rawKey, null);
  await (await storageFor('USER', dropped.userId)).exec('DROP TABLE session');
  await assert.rejects(dropped.stub.validateSession(droppedLogin.sessionToken), STORAGE_ERROR);

  // The schema itself refuses invalid states.
  const checked = await createUser();
  await assert.rejects((await storageFor('USER', checked.userId)).exec("UPDATE user SET status = 'superuser'"));
});

test('no plaintext keys, session tokens or device tokens are persisted or logged', async () => {
  server.clearLogs();
  const { userId, stub, rawKey } = await createUser();
  const login = await stub.authenticate(rawKey, null);
  const relogin = await stub.authenticate(rawKey, login.deviceToken);
  const replaced = await stub.replaceKey({ expectedKeyVersion: 1 });
  const secrets = [
    rawKey, rawKey.split('.')[3],
    login.sessionToken, login.sessionToken.split('.')[3], relogin.sessionToken,
    login.deviceToken, replaced.rawKey, replaced.rawKey.split('.')[3],
  ];

  const sql = await storageFor('USER', userId);
  const tables = (await sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'")).map(r => r.name);
  const dump = [];
  for (const table of tables) dump.push(...(await sql.exec(`SELECT * FROM "${table}"`)));
  const persisted = JSON.stringify(dump);
  const logged = JSON.stringify(server.getLogs());
  for (const secret of secrets) {
    assert.ok(!persisted.includes(secret), 'a raw secret was persisted');
    assert.ok(!logged.includes(secret), 'a raw secret was logged');
  }
  for (const row of await sql.exec('SELECT digest FROM key UNION ALL SELECT digest FROM session UNION ALL SELECT digest FROM device')) {
    assert.match(row.digest, /^[0-9a-f]{64}$/);
  }
});

// ---- P2.4-C M-06: replace-key never extends a key's lifetime ----------------

async function deadlines(binding, userId) {
  const sql = await storageFor(binding, userId);
  return sql.exec('SELECT version, status, expires_at FROM key ORDER BY version');
}

test('M-06 1, 7. a limited key is replaced with the identical absolute deadline, again and again; an explicit TTL can only shorten it', async () => {
  const { userId, stub } = await createUser('CLOCKED_USER', { keyTtlSeconds: 3600 });
  const [{ expires_at: original }] = await deadlines('CLOCKED_USER', userId);
  assert.ok(Number.isInteger(original));

  for (let version = 1; version <= 3; version++) {
    await stub.advanceClock(10 * MINUTE);
    const replaced = await stub.replaceKey({ expectedKeyVersion: version });
    assert.equal(replaced.ok, true);
    const rows = await deadlines('CLOCKED_USER', userId);
    assert.equal(rows.at(-1).expires_at, original, `replacement ${version} keeps the exact deadline (ms)`);
    assert.ok(rows.every(r => r.expires_at === original), 'no key ever gets a later deadline');
  }

  const longer = await stub.replaceKey({ expectedKeyVersion: 4, ttlSeconds: 24 * 3600 });
  assert.equal(longer.ok, true);
  assert.equal((await deadlines('CLOCKED_USER', userId)).at(-1).expires_at, original, 'a longer explicit TTL is capped');
  const shorter = await stub.replaceKey({ expectedKeyVersion: 5, ttlSeconds: 60 });
  assert.equal(shorter.ok, true);
  const shortened = (await deadlines('CLOCKED_USER', userId)).at(-1).expires_at;
  assert.ok(shortened < original, 'a shorter explicit TTL shortens it');
});

test('M-06 2. an unlimited key stays unlimited after replacement', async () => {
  const { userId, stub } = await createUser('CLOCKED_USER');
  await stub.advanceClock(60 * MINUTE);
  assert.equal((await stub.replaceKey({ expectedKeyVersion: 1 })).ok, true);
  assert.deepEqual((await deadlines('CLOCKED_USER', userId)).map(r => r.expires_at), [null, null]);
});

test('M-06 3. once the deadline has passed, replacement is refused and nothing changes', async () => {
  const { userId, stub, rawKey } = await createUser('CLOCKED_USER', { keyTtlSeconds: 60 });
  const login = await stub.authenticate(rawKey, null);
  assert.equal(login.ok, true);
  const before = await deadlines('CLOCKED_USER', userId);
  await stub.advanceClock(61_000);
  assert.deepEqual(await stub.replaceKey({ expectedKeyVersion: 1 }), { ok: false, reason: 'key_expired' });
  assert.deepEqual(await deadlines('CLOCKED_USER', userId), before, 'no new key, no revocation, no version bump');
  assert.equal((await stub.getState()).user.keyVersion, 1);
});

test('M-06 4. concurrent replacements of a limited key: exactly one wins, it keeps the deadline, one live key remains', async () => {
  const { userId, stub } = await createUser('CLOCKED_USER', { keyTtlSeconds: 3600 });
  const [{ expires_at: original }] = await deadlines('CLOCKED_USER', userId);
  const results = await Promise.all(Array.from({ length: 5 }, () => stub.replaceKey({ expectedKeyVersion: 1 })));
  assert.equal(results.filter(r => r.ok).length, 1);
  for (const loser of results.filter(r => !r.ok)) assert.equal(loser.reason, 'version_conflict');
  const rows = await deadlines('CLOCKED_USER', userId);
  assert.equal(rows.filter(r => r.status === 'unused' || r.status === 'claimed').length, 1);
  assert.equal(rows.at(-1).expires_at, original);
});

// ---- P2.4-C-FINAL F02: the deadline is judged by a clock read inside the transaction

test('F02 5. replaceKey: a deadline crossed between request start and the transaction refuses the replacement; CAS and keys untouched', async () => {
  const { userId, stub } = await createUser('CLOCKED_USER', { keyTtlSeconds: 60 });
  const before = await deadlines('CLOCKED_USER', userId);

  // Still inside the deadline when the transaction runs → allowed, exact deadline kept.
  await stub.jumpClockAtNextTransaction(30_000);
  assert.equal((await stub.replaceKey({ expectedKeyVersion: 1 })).ok, true);
  const afterOk = await deadlines('CLOCKED_USER', userId);
  assert.equal(afterOk.at(-1).expires_at, before[0].expires_at);

  // The pre-transaction work happens before the deadline, the transaction after it.
  await stub.jumpClockAtNextTransaction(31_000);
  assert.deepEqual(await stub.replaceKey({ expectedKeyVersion: 2 }), { ok: false, reason: 'key_expired' });
  assert.deepEqual(await deadlines('CLOCKED_USER', userId), afterOk, 'nothing written');
  assert.equal((await stub.getState()).user.keyVersion, 2, 'version unchanged');
  // The CAS still applies first: a stale version is a conflict, not an expiry.
  assert.deepEqual(await stub.replaceKey({ expectedKeyVersion: 1 }), { ok: false, reason: 'version_conflict' });
});

test('F02 5b. init: a recorded deadline crossed by the time the transaction runs mints nothing; one still ahead is used exactly', async () => {
  const lateId = randomBytes(16).toString('base64url');
  const late = stubFor('CLOCKED_USER', lateId);
  const lateDeadline = Date.now() + 30_000;
  await late.jumpClockAtNextTransaction(31_000);
  assert.deepEqual(await late.init(lateId, 'late', { keyExpiresAt: lateDeadline }), { ok: false, reason: 'key_ttl_elapsed' });
  assert.equal(await late.getState(), null, 'the object was not initialised');

  const onTimeId = randomBytes(16).toString('base64url');
  const onTime = stubFor('CLOCKED_USER', onTimeId);
  const deadline = Date.now() + 30_000;
  await onTime.jumpClockAtNextTransaction(29_000);
  assert.equal((await onTime.init(onTimeId, 'on-time', { keyExpiresAt: deadline })).ok, true);
  assert.equal((await deadlines('CLOCKED_USER', onTimeId))[0].expires_at, deadline, 'exact ms deadline');
  assert.deepEqual(await onTime.init(onTimeId, 'x', { keyExpiresAt: deadline, keyTtlSeconds: 60 }), { ok: false, reason: 'invalid_ttl' });
});

test('F02. no transaction callback in AccessUser is async (nothing awaits inside transactionSync)', () => {
  const source = fs.readFileSync(path.join(root, 'worker', 'v2', 'do', 'AccessUser.mjs'), 'utf8');
  assert.doesNotMatch(source, /#tx\(\s*async/);
  assert.doesNotMatch(source, /transactionSync\(\s*async/);
  for (const method of ['async init(', 'async replaceKey(']) {
    const body = source.slice(source.indexOf(method), source.indexOf('\n  }\n', source.indexOf(method)));
    const tx = body.slice(body.indexOf('this.#tx(() => {'));
    assert.ok(tx.length > 0, `${method} uses #tx`);
    assert.match(tx.slice(0, 400), /const now = this\.now\(\);/, `${method} reads the clock inside the transaction`);
    assert.doesNotMatch(tx, /\bawait\b/, `${method} awaits nothing inside the transaction`);
  }
});

// ---- P2.6: a session never outlives its key ---------------------------------

async function sessions(binding, userId) {
  const sql = await storageFor(binding, userId);
  return sql.exec('SELECT status, created_at, expires_at FROM session ORDER BY created_at');
}

test('P2.6 1. a session opened with a limited key is capped at the key deadline, even with steady activity', async () => {
  const { userId, stub, rawKey } = await createUser('CLOCKED_USER', { keyTtlSeconds: 3600 });
  const [{ expires_at: keyDeadline }] = await deadlines('CLOCKED_USER', userId);
  const login = await stub.authenticate(rawKey, null);
  assert.equal(login.ok, true);
  assert.equal(Date.parse(login.expiresAt), keyDeadline, 'login reports the capped deadline');
  assert.equal((await sessions('CLOCKED_USER', userId))[0].expires_at, keyDeadline, 'stored exactly at the key deadline, not 12 h');

  for (let elapsed = 0; elapsed < 50 * MINUTE; elapsed += 25 * MINUTE) {
    await stub.advanceClock(25 * MINUTE);
    assert.ok(await stub.validateSession(login.sessionToken), 'alive before the key deadline');
  }
  await stub.advanceClock(11 * MINUTE);
  assert.equal(await stub.validateSession(login.sessionToken), null, 'dead after the key deadline');
  assert.equal(await count('CLOCKED_USER', userId, "SELECT COUNT(*) AS n FROM key WHERE status = 'expired'"), 1, 'the key is marked expired');
  assert.equal(await count('CLOCKED_USER', userId, "SELECT COUNT(*) AS n FROM session WHERE status = 'expired'"), 1);
  assert.equal(await count('CLOCKED_USER', userId, "SELECT COUNT(*) AS n FROM session WHERE status = 'active'"), 0);
  assert.deepEqual(await stub.authenticate(rawKey, login.deviceToken), { ok: false, reason: 'invalid_key' }, 're-auth with the expired key is refused');
});

test('P2.6 2. a session whose stored deadline predates P2.6 still dies once the key has expired', async () => {
  const { userId, stub, rawKey } = await createUser('CLOCKED_USER', { keyTtlSeconds: 60 });
  const login = await stub.authenticate(rawKey, null);
  // Simulate a pre-P2.6 session row: 12 h absolute deadline, past the key's.
  const sql = await storageFor('CLOCKED_USER', userId);
  await sql.exec("UPDATE session SET expires_at = created_at + 43200000 WHERE status = 'active'");
  await stub.advanceClock(30_000);
  assert.ok(await stub.validateSession(login.sessionToken));
  await stub.advanceClock(31_000);
  assert.equal(await stub.validateSession(login.sessionToken), null, 'the live key check ends it');
  assert.equal(await count('CLOCKED_USER', userId, "SELECT COUNT(*) AS n FROM key WHERE status = 'expired'"), 1);
});

test('P2.6 3. a key without expiry (as v3) keeps the normal 12 h absolute session lifetime', async () => {
  const { userId, stub, rawKey } = await createUser('CLOCKED_USER');
  const login = await stub.authenticate(rawKey, null);
  const [row] = await sessions('CLOCKED_USER', userId);
  assert.equal(row.expires_at - row.created_at, 12 * 60 * MINUTE);
  await stub.advanceClock(25 * MINUTE);
  assert.ok(await stub.validateSession(login.sessionToken));
  assert.equal((await stub.getState()).keys[0].status, 'claimed');
});

test('P2.6 4. revoking the key or replacing it ends the session at once; the new key\'s session obeys the new deadline', async () => {
  const revoked = await createUser('CLOCKED_USER');
  const revokedLogin = await revoked.stub.authenticate(revoked.rawKey, null);
  const { keys } = await revoked.stub.getState();
  assert.deepEqual(await revoked.stub.revokeKey(keys[0].keyId), { ok: true });
  assert.equal(await revoked.stub.validateSession(revokedLogin.sessionToken), null);

  const { userId, stub, rawKey } = await createUser('CLOCKED_USER');
  const first = await stub.authenticate(rawKey, null);
  const replaced = await stub.replaceKey({ expectedKeyVersion: 1, ttlSeconds: 120 });
  assert.equal(replaced.ok, true);
  assert.equal(await stub.validateSession(first.sessionToken), null, 'the old key\'s session is gone');
  const next = await stub.authenticate(replaced.rawKey, first.deviceToken);
  assert.equal(next.ok, true);
  const newDeadline = (await deadlines('CLOCKED_USER', userId)).at(-1).expires_at;
  assert.ok(Number.isInteger(newDeadline), 'a TTL on replacement limits a formerly unlimited key');
  assert.equal(Date.parse(next.expiresAt), newDeadline);
  await stub.advanceClock(121_000);
  assert.equal(await stub.validateSession(next.sessionToken), null);
});

test('P2.6-R1 rollback compatibility: P2.6 writes only the pre-P2.6 schema and statuses, and stores every session deadline at or before its key deadline', async () => {
  const { userId, stub, rawKey } = await createUser('CLOCKED_USER', { keyTtlSeconds: 600 });
  const login = await stub.authenticate(rawKey, null);
  await stub.advanceClock(5 * MINUTE);
  assert.ok(await stub.validateSession(login.sessionToken));
  await stub.advanceClock(6 * MINUTE);
  assert.equal(await stub.validateSession(login.sessionToken), null);

  const sql = await storageFor('CLOCKED_USER', userId);
  const columns = async (table) => (await sql.exec(`SELECT name FROM pragma_table_info('${table}') ORDER BY cid`)).map(r => r.name);
  // The exact columns the pre-P2.6 code (base 09aeb59) reads and writes; schema.mjs is unchanged by P2.6, so no migration either way.
  assert.deepEqual(await columns('key'), ['key_id', 'version', 'digest', 'status', 'claimed_at', 'expires_at', 'created_at']);
  assert.deepEqual(await columns('session'), ['session_id', 'digest', 'device_id', 'status', 'created_at', 'last_seen_at', 'expires_at']);
  for (const { status } of await sql.exec('SELECT DISTINCT status FROM key')) assert.ok(['unused', 'claimed', 'revoked', 'expired'].includes(status), status);
  for (const { status } of await sql.exec('SELECT DISTINCT status FROM session')) assert.ok(['active', 'replaced', 'revoked', 'expired', 'logged_out'].includes(status), status);

  // The pre-P2.6 validateSession ends a session when now > session.expires_at.
  // Because P2.6 stores that deadline capped at the key's, a session opened
  // under P2.6 dies at the key deadline under the old code as well.
  const [{ expires_at: keyDeadline }] = await deadlines('CLOCKED_USER', userId);
  const [session] = await sessions('CLOCKED_USER', userId);
  assert.ok(session.expires_at <= keyDeadline, 'stored session deadline never past the key deadline');
});

test('missing ROUTING_SECRET fails closed', async () => {
  await server.update({ root, workers: [{ configPath: CONFIG, secrets: {} }] });
  worker = server.getWorker();
  const userId = newUserId();
  await assert.rejects(stubFor('USER', userId).init(userId, 'no secret'), /storage_unavailable/);
});
