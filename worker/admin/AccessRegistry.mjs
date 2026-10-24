// VI Access v0.2 — user registry for the Admin Worker: a single SQLite
// Durable Object (name "registry") that lists which users exist, for the
// Access Manager. It holds metadata only — userId, label, creation state and
// an audit trail. No raw keys, digests, session or device tokens, and no
// access decisions: login and session checks never consult it; every user
// operation is decided by that user's AccessUser object.
//
// Creation is registry-first: reserve() records a `pending` user before its
// AccessUser object is initialised, so a half-finished creation is visible to
// the OWNER instead of leaving an unlisted user behind.
//
// P2.4-B4 recovery model (no new states, no schema change):
//   pending → ready   only through completeReady(), which flips the state AND
//                     closes that creation's audit row in one transaction —
//                     a ready user without its audit outcome cannot exist.
// Audit rows are opened as outcome 'started' BEFORE the operation they record
// (reserve() / beginAudit()) and closed afterwards (completeReady() /
// finishAudit()). A row still 'started' therefore means "the outcome was
// never confirmed"; reconcile marks those 'unconfirmed' — never silently
// dropped, and a late finishAudit() still overwrites it with the real result.
import { DurableObject } from 'cloudflare:workers';
import { newUserId } from '../v2/do/keyFormat.mjs';

// v2 (P2.4-B4-F01, additive): each user row records the key policy its
// creation request asked for, so a recovered creation can honour it instead of
// minting an open-ended key:
//   key_policy      'none' (explicitly no expiry) | 'ttl' | NULL (row predates
//                   v2: unknown — the OWNER must decide explicitly)
//   key_expires_at  for 'ttl': the absolute deadline fixed at request time (ms)
// Metadata only — never a key, digest or token. Columns carry no CHECK
// constraint (validated in code) so the migration stays a plain ADD COLUMN.
const SCHEMA_VERSION = 2;
const MIGRATION_V2 = [
  'ALTER TABLE users ADD COLUMN key_policy TEXT',
  'ALTER TABLE users ADD COLUMN key_expires_at INTEGER',
];
const DDL_V1 = `
CREATE TABLE IF NOT EXISTS users (
  user_id    TEXT PRIMARY KEY,
  label      TEXT NOT NULL,
  state      TEXT NOT NULL CHECK (state IN ('pending', 'ready')),
  request_id TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at      INTEGER NOT NULL,
  action  TEXT NOT NULL,
  user_id TEXT,
  outcome TEXT NOT NULL
);
`;

const toIso = (ms) => (ms === null || ms === undefined ? null : new Date(ms).toISOString());

// { mode: 'none' | 'ttl' | 'unknown', expiresAtMs } — anything other than the
// two known values (including NULL from a pre-v2 row) reads as 'unknown'.
function keyPolicyOf(row) {
  if (row.key_policy === 'none') return { mode: 'none', expiresAtMs: null };
  if (row.key_policy === 'ttl' && Number.isInteger(row.key_expires_at)) return { mode: 'ttl', expiresAtMs: row.key_expires_at };
  return { mode: 'unknown', expiresAtMs: null };
}

export class AccessRegistry extends DurableObject {
  #fault = null;

  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    ctx.blockConcurrencyWhile(async () => {
      try {
        // Versioned, additive, all-or-nothing: a v1 registry gains the v2
        // columns with every existing row preserved (key_policy NULL =
        // unknown); anything newer than this code understands is a fault.
        ctx.storage.transactionSync(() => {
          this.sql.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
          const row = this.sql.exec("SELECT v FROM meta WHERE k = 'schema_version'").toArray()[0];
          const version = row ? Number(row.v) : 0;
          if (!Number.isInteger(version) || version < 0 || version > SCHEMA_VERSION) throw new Error('schema_mismatch');
          if (version < 1) this.sql.exec(DDL_V1);
          if (version < 2) for (const ddl of MIGRATION_V2) this.sql.exec(ddl);
          this.sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES ('schema_version', ?)", String(SCHEMA_VERSION));
        });
      } catch {
        this.#fault = 'schema';
      }
    });
  }

  // Idempotent per requestId: a retried create returns the same userId (and
  // its current state). Every attempt — first or retry — opens its own
  // 'create_user' audit row in the same transaction. The key policy is fixed
  // by the FIRST attempt: keyTtlSeconds (positive integer) → 'ttl' with a
  // deadline of now + ttl; null → explicit 'none'. A retry can never change it.
  async reserve(requestId, label, keyTtlSeconds = null) {
    return this.#guarded(() => {
      const now = Date.now();
      const existing = this.sql.exec('SELECT * FROM users WHERE request_id = ?', requestId).toArray()[0];
      const userId = existing ? existing.user_id : newUserId();
      if (!existing) {
        const policy = keyTtlSeconds === null ? 'none' : 'ttl';
        const deadline = keyTtlSeconds === null ? null : now + keyTtlSeconds * 1000;
        this.sql.exec(
          `INSERT INTO users (user_id, label, state, request_id, created_at, updated_at, key_policy, key_expires_at)
           VALUES (?, ?, 'pending', ?, ?, ?, ?, ?)`,
          userId, label, requestId, now, now, policy, deadline,
        );
      }
      const auditId = this.#openAudit('create_user', userId, now);
      const row = this.sql.exec('SELECT * FROM users WHERE user_id = ?', userId).toArray()[0];
      return { userId, label: row.label, state: row.state, reused: Boolean(existing), auditId, keyPolicy: keyPolicyOf(row) };
    });
  }

  // Records the OWNER's explicit decision for a row whose policy is unknown
  // (created before v2). Never overwrites a known policy.
  async setKeyPolicy(userId, policy, keyTtlSeconds = null) {
    return this.#guarded(() => {
      const now = Date.now();
      const deadline = policy === 'ttl' ? now + keyTtlSeconds * 1000 : null;
      const result = this.sql.exec(
        'UPDATE users SET key_policy = ?, key_expires_at = ?, updated_at = ? WHERE user_id = ? AND key_policy IS NULL',
        policy, deadline, now, userId,
      );
      const row = this.sql.exec('SELECT * FROM users WHERE user_id = ?', userId).toArray()[0];
      return { ok: result.rowsWritten > 0, keyPolicy: row ? keyPolicyOf(row) : null };
    });
  }

  // pending → ready and the audit outcome, atomically. auditId may be null
  // (reconcile has no open row of its own): a fresh closed row is written.
  // Idempotent: an already-ready user stays ready.
  async completeReady(userId, auditId, outcome) {
    return this.#guarded(() => {
      const now = Date.now();
      const row = this.sql.exec('SELECT state FROM users WHERE user_id = ?', userId).toArray()[0];
      if (!row) return { ok: false };
      this.sql.exec("UPDATE users SET state = 'ready', updated_at = ? WHERE user_id = ?", now, userId);
      if (auditId === null || auditId === undefined) {
        this.sql.exec('INSERT INTO audit (at, action, user_id, outcome) VALUES (?, ?, ?, ?)', now, 'create_user', userId, outcome);
      } else {
        this.sql.exec('UPDATE audit SET outcome = ? WHERE id = ?', outcome, auditId);
      }
      return { ok: true, wasReady: row.state === 'ready' };
    });
  }

  // Kept for P2.3 callers: marks ready with a closed audit row.
  async markReady(userId) {
    return this.completeReady(userId, null, 'ready');
  }

  async get(userId) {
    return this.#guarded(() => {
      const row = this.sql.exec('SELECT * FROM users WHERE user_id = ?', userId).toArray()[0];
      return row ? { userId: row.user_id, label: row.label, state: row.state, createdAt: toIso(row.created_at), keyPolicy: keyPolicyOf(row) } : null;
    });
  }

  async listPending() {
    return this.#guarded(() => this.sql.exec("SELECT * FROM users WHERE state = 'pending' ORDER BY created_at, user_id")
      .toArray()
      .map(r => ({ userId: r.user_id, label: r.label, createdAt: toIso(r.created_at), keyPolicy: keyPolicyOf(r) })));
  }

  async beginAudit(action, userId) {
    return this.#guarded(() => ({ auditId: this.#openAudit(action, userId, Date.now()) }));
  }

  async finishAudit(auditId, outcome) {
    return this.#guarded(() => ({ ok: this.sql.exec('UPDATE audit SET outcome = ? WHERE id = ?', outcome, auditId).rowsWritten > 0 }));
  }

  async listUnfinishedAudits() {
    return this.#guarded(() => this.sql.exec("SELECT id, at, action, user_id FROM audit WHERE outcome = 'started' ORDER BY id")
      .toArray()
      .map(r => ({ auditId: r.id, at: toIso(r.at), action: r.action, userId: r.user_id })));
  }

  // Reconcile: an outcome nobody confirmed is recorded as such, never erased.
  async markUnfinishedAuditsUnconfirmed() {
    return this.#guarded(() => ({
      count: this.sql.exec("UPDATE audit SET outcome = 'unconfirmed' WHERE outcome = 'started'").rowsWritten,
    }));
  }

  #openAudit(action, userId, now) {
    this.sql.exec("INSERT INTO audit (at, action, user_id, outcome) VALUES (?, ?, ?, 'started')", now, action, userId ?? null);
    return this.sql.exec('SELECT last_insert_rowid() AS id').toArray()[0].id;
  }

  async has(userId) {
    return this.#guarded(() => this.sql.exec('SELECT 1 FROM users WHERE user_id = ?', userId).toArray().length > 0);
  }

  async list() {
    return this.#guarded(() => this.sql.exec('SELECT user_id, label, state, created_at FROM users ORDER BY created_at, user_id')
      .toArray()
      .map(r => ({ userId: r.user_id, label: r.label, state: r.state, createdAt: toIso(r.created_at) })));
  }

  async audit(action, userId, outcome) {
    return this.#guarded(() => {
      this.sql.exec('INSERT INTO audit (at, action, user_id, outcome) VALUES (?, ?, ?, ?)', Date.now(), action, userId ?? null, outcome);
      return { ok: true };
    });
  }

  async #guarded(fn) {
    try {
      if (this.#fault) throw new Error(this.#fault);
      if (this.sql.exec("SELECT v FROM meta WHERE k = 'schema_version'").toArray()[0]?.v !== String(SCHEMA_VERSION)) {
        throw new Error('schema_mismatch');
      }
      return this.ctx.storage.transactionSync(fn);
    } catch {
      throw new Error('storage_unavailable');
    }
  }
}
