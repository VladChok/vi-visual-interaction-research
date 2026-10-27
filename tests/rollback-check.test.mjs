// P2.6-R1 — the read-only pre-rollback check (scripts/rollback-check.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assessGatewayRollback } from '../scripts/rollback-check.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NOW = Date.parse('2026-10-27T12:00:00Z');
const row = (status, keys, userId = 'ownerFixtureUser0001') => ({ user: { userId, status }, keys });

test('rollback check: no expiry (as v3), revoked/expired keys and disabled users are SAFE', () => {
  const users = [
    row('active', [{ keyId: 'v1Fixture', status: 'revoked', expiresAt: null }, { keyId: 'v3Fixture', status: 'claimed', expiresAt: null }]),
    row('disabled', [{ keyId: 'zzzz1111', status: 'claimed', expiresAt: '2027-01-01T00:00:00Z' }], 'disabledFixture'),
    row('active', [{ keyId: 'past1111', status: 'claimed', expiresAt: '2026-10-27T11:59:59Z' }], 'pastUser'),
    row('active', [{ keyId: 'gone1111', status: 'expired', expiresAt: '2027-01-01T00:00:00Z' }], 'expUser1'),
  ];
  assert.deepEqual(assessGatewayRollback({ users }, { now: NOW }), { safe: true, checkedUsers: 4, findings: [] });
});

test('rollback check: an active user with a live key and a future deadline is NOT SAFE, reported by short ids only', () => {
  const users = [row('active', [{ keyId: 'limitKey9', status: 'unused', expiresAt: '2026-10-28T12:00:00Z' }], 'limitedUserId123')];
  const result = assessGatewayRollback({ users }, { now: NOW });
  assert.equal(result.safe, false);
  assert.deepEqual(result.findings, [{ userId: 'limi…', keyId: 'limi…', keyStatus: 'unused', expiresAt: '2026-10-28T12:00:00.000Z', reason: 'limited_live_key' }]);
  assert.doesNotMatch(JSON.stringify(result), /limitedUserId123|limitKey9/);
});

test('rollback check: a pre-P2.6 session stored past its (already passed) key deadline is NOT SAFE', () => {
  const users = [{
    user: { userId: 'oldSessionUser01', status: 'active' },
    keys: [{ keyId: 'pastKey1', status: 'claimed', expiresAt: '2026-10-27T11:00:00Z' }],
    session: { status: 'active', expiresAt: '2026-10-27T20:00:00Z' },
  }];
  const result = assessGatewayRollback({ users }, { now: NOW });
  assert.equal(result.safe, false);
  assert.equal(result.findings[0].reason, 'session_outlives_key');
});

test('rollback check: unreadable input fails, it never passes by default', () => {
  assert.throws(() => assessGatewayRollback({}), /expected/);
  const odd = assessGatewayRollback([row('active', [{ keyId: 'k', status: 'claimed', expiresAt: 'soon' }])], { now: NOW });
  assert.equal(odd.safe, false);
  assert.equal(odd.findings[0].reason, 'unreadable_deadline');
});

test('rollback check CLI: exit 0 SAFE, 2 NOT SAFE, 1 bad input', () => {
  const run = (input) => {
    try {
      return { code: 0, out: execFileSync(process.execPath, ['scripts/rollback-check.mjs'], { cwd: root, input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }) };
    } catch (err) {
      return { code: err.status, out: String(err.stdout) };
    }
  };
  assert.equal(run(JSON.stringify({ users: [row('active', [{ keyId: 'k', status: 'claimed', expiresAt: null }])] })).code, 0);
  const unsafe = run(JSON.stringify({ users: [row('active', [{ keyId: 'k', status: 'claimed', expiresAt: '2999-01-01T00:00:00Z' }])] }));
  assert.equal(unsafe.code, 2);
  assert.match(unsafe.out, /NOT SAFE/);
  assert.equal(run('not json').code, 1);
});
