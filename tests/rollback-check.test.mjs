// P2.6-R1/R2 — the read-only pre-rollback check (scripts/rollback-check.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assessGatewayRollback } from '../scripts/rollback-check.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NOW = Date.parse('2026-10-27T12:00:00Z');
// The shape of one GET /admin/users row (worker/admin/handler.mjs listUsers).
const row = (status, keys, userId = 'ownerFixtureUser0001', extra = {}) =>
  ({ user: { userId, status }, keys, device: null, session: null, lastLoginAt: null, registryState: 'ready', ...extra });
const key = (keyId, status, expiresAt = null) => ({ keyId, status, expiresAt });
const check = (users, expectedUsers = users.length) => assessGatewayRollback({ users }, { now: NOW, expectedUsers });
const reasons = (result) => result.findings.map(f => f.reason);
const SAFE_ROW = row('active', [key('v3FixtureKey', 'claimed')]);

test('rollback check: no expiry (as v3), revoked/expired keys and disabled users are SAFE', () => {
  const users = [
    row('active', [key('v1FixtureKey', 'revoked'), key('v3FixtureKey', 'claimed')]),
    row('disabled', [key('zzzz1111', 'claimed', '2027-01-01T00:00:00Z')], 'disabledFixture'),
    row('active', [key('past1111', 'claimed', '2026-10-27T11:59:59Z')], 'pastUser'),
    row('active', [key('gone1111', 'expired', '2027-01-01T00:00:00Z')], 'expUser1'),
  ];
  assert.deepEqual(check(users), { safe: true, checkedUsers: 4, expectedUsers: 4, findings: [] });
});

test('rollback check: an active user with a live key and a future deadline is NOT SAFE, reported by short ids only', () => {
  const result = check([row('active', [key('limitKey9', 'unused', '2026-10-28T12:00:00Z')], 'limitedUserId123')]);
  assert.equal(result.safe, false);
  assert.deepEqual(result.findings, [{ userId: 'limi…', keyId: 'limi…', keyStatus: 'unused', expiresAt: '2026-10-28T12:00:00.000Z', reason: 'limited_live_key' }]);
  assert.doesNotMatch(JSON.stringify(result), /limitedUserId123|limitKey9/);
});

test('rollback check: a pre-P2.6 session stored past its (already passed) key deadline is NOT SAFE', () => {
  const result = check([row('active', [key('pastKey1', 'claimed', '2026-10-27T11:00:00Z')], 'oldSessionUser01', {
    session: { status: 'active', expiresAt: '2026-10-27T20:00:00Z' },
  })]);
  assert.equal(result.safe, false);
  assert.deepEqual(reasons(result), ['session_outlives_key']);
});

test('P2.6-R2 rollback check: the expected user count is mandatory and a short or padded snapshot is NOT SAFE', () => {
  for (const bad of [undefined, 0, -1, 1.5, '2', NaN]) {
    assert.throws(() => assessGatewayRollback({ users: [SAFE_ROW] }, { now: NOW, expectedUsers: bad }), /expected number of users/);
  }
  assert.deepEqual(reasons(check([SAFE_ROW], 2)), ['user_count_mismatch']);
  assert.deepEqual(check([SAFE_ROW], 2).findings[0], { reason: 'user_count_mismatch', got: 1 });
  assert.deepEqual(reasons(check([], 2)), ['user_count_mismatch'], 'an empty Admin answer');
  assert.deepEqual(reasons(check([SAFE_ROW, row('active', [key('otherKey01', 'claimed')], 'otherUser001')], 1)), ['user_count_mismatch']);
});

test('P2.6-R2 rollback check: empty, non-object or wrongly shaped Admin answers are NOT SAFE, never SAFE by default', () => {
  for (const input of [null, undefined, 42, 'users', [], [SAFE_ROW], {}, { users: null }, { users: {} }, { users: 'x' }, { error: 'internal' }]) {
    const result = assessGatewayRollback(input, { now: NOW, expectedUsers: 1 });
    assert.equal(result.safe, false, JSON.stringify(input));
    assert.deepEqual(reasons(result), ['malformed_snapshot']);
  }
});

test('P2.6-R2 rollback check: incomplete or corrupted user rows are findings, never skipped', () => {
  const cases = [
    [null, 'malformed_user'],
    ['row', 'malformed_user'],
    [{ keys: [] }, 'malformed_user'],
    [{ ...SAFE_ROW, user: { status: 'active' } }, 'malformed_user_id'],
    [{ ...SAFE_ROW, user: { userId: '', status: 'active' } }, 'malformed_user_id'],
    [{ ...SAFE_ROW, user: { userId: 'has space in it', status: 'active' } }, 'malformed_user_id'],
    [{ ...SAFE_ROW, user: { userId: 'ownerFixtureUser0001' } }, 'unknown_user_status'],
    [{ ...SAFE_ROW, user: { userId: 'ownerFixtureUser0001', status: 'suspended' } }, 'unknown_user_status'],
    [{ ...SAFE_ROW, registryState: 'unconfirmed' }, 'incomplete_user'],
    [{ ...SAFE_ROW, registryState: undefined }, 'incomplete_user'],
    [{ ...SAFE_ROW, keys: undefined }, 'malformed_keys'],
    [{ ...SAFE_ROW, keys: {} }, 'malformed_keys'],
    [{ ...SAFE_ROW, keys: [] }, 'no_keys'],
    [{ ...SAFE_ROW, session: undefined }, 'missing_session_field'],
    [{ ...SAFE_ROW, session: 'active' }, 'malformed_session'],
    [{ ...SAFE_ROW, session: { status: 'weird' } }, 'malformed_session'],
    [{ ...SAFE_ROW, session: { status: 'active' } }, 'malformed_session'],
    [{ ...SAFE_ROW, session: { status: 'active', expiresAt: 'tomorrow' } }, 'malformed_session'],
  ];
  for (const [bad, reason] of cases) {
    const result = check([bad]);
    assert.equal(result.safe, false, JSON.stringify(bad));
    assert.ok(reasons(result).includes(reason), `${JSON.stringify(bad)} → ${reasons(result)}`);
  }
  // A pending user (created, never initialised) is not settled either.
  const pending = { user: { userId: 'pendingUser001', label: 'x', status: 'pending' }, keys: [], device: null, session: null, lastLoginAt: null, registryState: 'pending' };
  assert.deepEqual(reasons(check([pending])), ['incomplete_user', 'unknown_user_status']);
});

test('P2.6-R2 rollback check: corrupted keys and duplicate users are findings, even for a disabled user', () => {
  const cases = [
    [[null], 'malformed_key'],
    [[{ status: 'claimed', expiresAt: null }], 'malformed_key'],
    [[key('short', 'claimed')], 'malformed_key'],
    [[key('v3FixtureKey', 'live')], 'unknown_key_status'],
    [[key('v3FixtureKey', undefined)], 'unknown_key_status'],
    [[key('v3FixtureKey', 'claimed', 'soon')], 'malformed_deadline'],
    [[key('v3FixtureKey', 'claimed', 1793448000000)], 'malformed_deadline'],
    [[key('v3FixtureKey', 'claimed', '2027-02-30T00:00:00Z')], 'malformed_deadline'],
    [[{ keyId: 'v3FixtureKey', status: 'claimed' }], 'malformed_deadline'],
    [[key('v3FixtureKey', 'claimed'), key('v4FixtureKey', 'unused')], 'several_live_keys'],
  ];
  for (const [keys, reason] of cases) {
    for (const status of ['active', 'disabled']) {
      const result = check([row(status, keys)]);
      assert.equal(result.safe, false, `${status} ${JSON.stringify(keys)}`);
      assert.ok(reasons(result).includes(reason), `${status} ${JSON.stringify(keys)} → ${reasons(result)}`);
    }
  }
  const twice = check([SAFE_ROW, SAFE_ROW]);
  assert.deepEqual(reasons(twice), ['duplicate_user']);
});

test('P2.6-R2 rollback check: the output carries short ids or (invalid) only — no label, full id or other input value', () => {
  const users = [
    { ...row('active', [key('secretLikeKeyId9876', 'unused', '2027-01-01T00:00:00Z')], 'fullUserIdFixture42'), user: { userId: 'fullUserIdFixture42', label: 'Private Label', status: 'active' } },
    { ...SAFE_ROW, user: { userId: 'vi2.notAnId.payload', status: 'active' } },
    row('active', [{ keyId: 'bad key with spaces', status: 'claimed', expiresAt: null }], 'thirdUserFixture'),
  ];
  const out = JSON.stringify(check(users, 5));
  for (const leaked of ['fullUserIdFixture42', 'secretLikeKeyId9876', 'Private Label', 'vi2.notAnId', 'payload', 'bad key', 'thirdUserFixture']) {
    assert.ok(!out.includes(leaked), leaked);
  }
  assert.match(out, /"userId":"full…"/);
  assert.match(out, /"userId":"\(invalid\)"/);
});

test('rollback check CLI: exit 0 SAFE, 2 NOT SAFE, 1 bad input or missing --expect-users; input is never echoed', () => {
  const run = (input, args = ['--expect-users=1']) => {
    try {
      return { code: 0, out: execFileSync(process.execPath, ['scripts/rollback-check.mjs', ...args], { cwd: root, input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }), err: '' };
    } catch (err) {
      return { code: err.status, out: String(err.stdout), err: String(err.stderr) };
    }
  };
  const safe = JSON.stringify({ users: [SAFE_ROW] });
  assert.equal(run(safe).code, 0);
  const unsafe = run(JSON.stringify({ users: [row('active', [key('v3FixtureKey', 'claimed', '2999-01-01T00:00:00Z')])] }));
  assert.equal(unsafe.code, 2);
  assert.match(unsafe.out, /NOT SAFE/);
  assert.equal(run(safe, ['--expect-users=2']).code, 2, 'snapshot shorter than expected');
  assert.equal(run(JSON.stringify({ users: [] })).code, 2, 'empty Admin answer');
  assert.equal(run('').code, 1, 'no input');
  const notJson = run('{"users":[{"user":{"userId":"ownerFixtureUser0001"');
  assert.equal(notJson.code, 1);
  assert.doesNotMatch(notJson.err + notJson.out, /ownerFixtureUser0001/);
  for (const args of [[], ['--expect-users=0'], ['--expect-users=x'], ['--expect-users'], ['--other']]) {
    const r = run(safe, args);
    assert.equal(r.code, 1, JSON.stringify(args));
    assert.match(r.err, /NOT SAFE/);
  }
});
