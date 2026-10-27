// P2.6-R1/R2 — read-only pre-rollback check for the staging gateway.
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
// R2: fail closed. SAFE is reported only for a complete, well-formed snapshot
// with exactly the expected number of users, each fully readable. Anything
// missing, malformed, duplicated, pending or unknown is a finding, never a
// pass. The expected user count is mandatory, so an empty or truncated Admin
// answer can never look complete.
//
// Input: the JSON body of the Admin Worker's GET /admin/users (sanitized: it
// carries no secrets), on stdin. Output: shortened ids only, never a label,
// a full id, a digest or anything else from the input. Exit code 0 = SAFE,
// 2 = NOT SAFE (rollback needs an OWNER decision first), 1 = unusable input
// or arguments. It reads nothing else and changes nothing.
//
//   node scripts/rollback-check.mjs --expect-users=<n> < users.json
import { fileURLToPath } from 'node:url';

const USER_STATUSES = new Set(['active', 'disabled']);
const KEY_STATUSES = new Set(['unused', 'claimed', 'revoked', 'expired']);
const SESSION_STATUSES = new Set(['active', 'replaced', 'revoked', 'expired', 'logged_out']);
const LIVE = new Set(['unused', 'claimed']);
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
// Four characters and an ellipsis, and only from a well-formed id.
const short = (id) => (typeof id === 'string' && ID_RE.test(id) ? id.slice(0, 4) + '…' : '(invalid)');
// A UTC ISO instant that names a real date: Date.parse alone would roll an
// impossible one (2027-02-30) over to another day instead of rejecting it.
const instant = (v) => {
  if (typeof v !== 'string' || !ISO_RE.test(v)) return NaN;
  const ms = Date.parse(v);
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 19) === v.slice(0, 19) ? ms : NaN;
};

export function assessGatewayRollback(input, { now = Date.now(), expectedUsers } = {}) {
  if (!Number.isInteger(expectedUsers) || expectedUsers < 1) {
    throw new Error('the expected number of users is required (--expect-users=<n>, n >= 1)');
  }
  const findings = [];
  const add = (reason, userId = null, keyId = null, extra = {}) =>
    findings.push({ reason, ...(userId === null ? {} : { userId: short(userId) }), ...(keyId === null ? {} : { keyId: short(keyId) }), ...extra });

  if (!isObject(input) || !Array.isArray(input.users)) {
    add('malformed_snapshot');
    return { safe: false, checkedUsers: 0, expectedUsers, findings };
  }
  const rows = input.users;
  if (rows.length !== expectedUsers) add('user_count_mismatch', null, null, { got: rows.length });

  const seen = new Set();
  for (const row of rows) {
    if (!isObject(row) || !isObject(row.user)) { add('malformed_user'); continue; }
    const user = row.user;
    const userId = user.userId;
    if (typeof userId !== 'string' || !ID_RE.test(userId)) { add('malformed_user_id', userId); continue; }
    if (seen.has(userId)) add('duplicate_user', userId);
    seen.add(userId);
    // The Admin listing always carries registryState; anything but 'ready'
    // (pending, unconfirmed, missing) is a user whose state is not settled.
    if (row.registryState !== 'ready') add('incomplete_user', userId);
    if (!USER_STATUSES.has(user.status)) { add('unknown_user_status', userId); continue; }
    if (!Array.isArray(row.keys)) { add('malformed_keys', userId); continue; }
    if (row.keys.length === 0) { add('no_keys', userId); continue; }

    let live = 0;
    let rowOk = true;
    const deadlines = [];
    for (const key of row.keys) {
      if (!isObject(key) || typeof key.keyId !== 'string' || !ID_RE.test(key.keyId)) { add('malformed_key', userId); rowOk = false; continue; }
      if (!KEY_STATUSES.has(key.status)) { add('unknown_key_status', userId, key.keyId); rowOk = false; continue; }
      if (key.expiresAt !== null && Number.isNaN(instant(key.expiresAt))) { add('malformed_deadline', userId, key.keyId); rowOk = false; continue; }
      if (!LIVE.has(key.status)) continue;
      live++;
      if (key.expiresAt !== null) deadlines.push({ keyId: key.keyId, status: key.status, at: instant(key.expiresAt) });
    }
    if (live > 1) add('several_live_keys', userId);

    const session = row.session;
    let sessionEnd = null;
    if (session !== null && session !== undefined) {
      if (!isObject(session) || !SESSION_STATUSES.has(session.status)) { add('malformed_session', userId); rowOk = false; }
      else if (session.status === 'active') {
        sessionEnd = instant(session.expiresAt);
        if (Number.isNaN(sessionEnd)) { add('malformed_session', userId); rowOk = false; }
      }
    } else if (session === undefined) {
      add('missing_session_field', userId);
      rowOk = false;
    }
    if (!rowOk || user.status !== 'active') continue; // a disabled user cannot log in under either version

    for (const d of deadlines) {
      if (d.at > now) {
        add('limited_live_key', userId, d.keyId, { keyStatus: d.status, expiresAt: new Date(d.at).toISOString() });
      } else if (sessionEnd !== null && sessionEnd > d.at) {
        // Only a session opened before P2.6 can be stored past its key's
        // deadline; P2.6 ends it on its next request, the old code would not.
        add('session_outlives_key', userId, d.keyId, { keyStatus: d.status, expiresAt: new Date(d.at).toISOString() });
      }
    }
  }
  return { safe: findings.length === 0, checkedUsers: rows.length, expectedUsers, findings };
}

function parseArgs(argv) {
  let expectedUsers;
  for (const arg of argv) {
    const m = /^--expect-users=(\d{1,4})$/.exec(arg);
    if (m) expectedUsers = Number(m[1]);
    else throw new Error('unknown argument');
  }
  return { expectedUsers };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  let raw = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => { raw += chunk; });
  process.stdin.on('end', () => {
    let result;
    try {
      const { expectedUsers } = parseArgs(process.argv.slice(2));
      let input;
      try { input = JSON.parse(raw); } catch { throw new Error('input is not JSON'); }
      result = assessGatewayRollback(input, { expectedUsers });
    } catch (err) {
      // Never echoes the input.
      console.error('rollback-check: NOT SAFE — ' + err.message);
      process.exit(1);
    }
    console.log(JSON.stringify(result, null, 2));
    console.log(result.safe
      ? 'SAFE: the snapshot is complete and no active user has a live key with a future deadline; a pre-P2.6 gateway rollback weakens no issued key.'
      : 'NOT SAFE: the snapshot is incomplete or some keys would outlive their deadline under a pre-P2.6 gateway. OWNER decision first (report section 8.3).');
    process.exit(result.safe ? 0 : 2);
  });
}
