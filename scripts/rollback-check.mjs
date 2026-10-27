// P2.6-R1 — read-only pre-rollback check for the staging gateway.
//
// Rolling the gateway back to a pre-P2.6 version (e.g. 6e0b2a62) also rolls
// back the AccessUser Durable Object code it hosts. That code still refuses
// an expired key at login and still enforces every session's STORED deadline
// (so sessions opened under P2.6, whose deadline is capped at the key's, stay
// capped). What it lacks is the P2.6 cap for NEW sessions and the per-request
// live-key check: a login shortly before a limited key's deadline would get a
// session of up to 12 h past it. So a pre-P2.6 rollback weakens protection
// exactly for users who still have a live key with a future deadline.
//
// Input: the JSON body of the Admin Worker's GET /admin/users (sanitized: it
// carries no secrets), on stdin. Output: shortened ids only. Exit code 0 =
// SAFE, 2 = NOT SAFE (rollback needs an OWNER decision first), 1 = bad input.
// It reads nothing else and changes nothing.
//
//   node scripts/rollback-check.mjs < users.json
import { fileURLToPath } from 'node:url';

const short = (id) => String(id ?? '').slice(0, 4) + '…';
const LIVE = new Set(['unused', 'claimed']);

export function assessGatewayRollback(input, { now = Date.now() } = {}) {
  const rows = Array.isArray(input) ? input : input?.users;
  if (!Array.isArray(rows)) throw new Error('expected the GET /admin/users body ({ users: [...] })');
  const findings = [];
  for (const row of rows) {
    const user = row?.user ?? {};
    if (user.status !== 'active') continue; // a disabled user cannot log in under either version
    for (const key of row.keys ?? []) {
      if (!LIVE.has(key.status) || key.expiresAt == null) continue;
      const deadline = Date.parse(key.expiresAt);
      if (!Number.isFinite(deadline)) {
        findings.push({ userId: short(user.userId), keyId: short(key.keyId), keyStatus: key.status, expiresAt: String(key.expiresAt), reason: 'unreadable_deadline' });
      } else if (deadline > now) {
        findings.push({ userId: short(user.userId), keyId: short(key.keyId), keyStatus: key.status, expiresAt: new Date(deadline).toISOString(), reason: 'limited_live_key' });
      } else if (row.session?.status === 'active' && row.session.expiresAt && Date.parse(row.session.expiresAt) > deadline) {
        // Only a session opened before P2.6 can be stored past its key's deadline;
        // P2.6 ends it on its next request, the pre-P2.6 code would not.
        findings.push({ userId: short(user.userId), keyId: short(key.keyId), keyStatus: key.status, expiresAt: new Date(deadline).toISOString(), reason: 'session_outlives_key' });
      }
    }
  }
  return { safe: findings.length === 0, checkedUsers: rows.length, findings };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  let raw = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => { raw += chunk; });
  process.stdin.on('end', () => {
    let result;
    try {
      result = assessGatewayRollback(JSON.parse(raw));
    } catch (err) {
      console.error('rollback-check: ' + err.message);
      process.exit(1);
    }
    console.log(JSON.stringify(result, null, 2));
    console.log(result.safe
      ? 'SAFE: no active user has a live key with a future deadline; a pre-P2.6 gateway rollback weakens no issued key.'
      : 'NOT SAFE: a pre-P2.6 gateway rollback would let these keys open sessions past their deadline. OWNER decision first (section 8.3).');
    process.exit(result.safe ? 0 : 2);
  });
}
