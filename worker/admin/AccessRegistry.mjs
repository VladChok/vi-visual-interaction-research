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
import { DurableObject } from 'cloudflare:workers';
import { newUserId } from '../v2/do/keyFormat.mjs';

const SCHEMA_VERSION = 1;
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

export class AccessRegistry extends DurableObject {
  #fault = null;

  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    ctx.blockConcurrencyWhile(async () => {
      try {
        ctx.storage.transactionSync(() => {
          this.sql.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
          const row = this.sql.exec("SELECT v FROM meta WHERE k = 'schema_version'").toArray()[0];
          if (row && row.v !== String(SCHEMA_VERSION)) throw new Error('schema_mismatch');
          this.sql.exec(DDL_V1);
          this.sql.exec("INSERT OR IGNORE INTO meta (k, v) VALUES ('schema_version', ?)", String(SCHEMA_VERSION));
        });
      } catch {
        this.#fault = 'schema';
      }
    });
  }

  // Idempotent per requestId: a retried create returns the same userId.
  async reserve(requestId, label) {
    return this.#guarded(() => {
      const now = Date.now();
      const existing = this.sql.exec('SELECT * FROM users WHERE request_id = ?', requestId).toArray()[0];
      if (existing) return { userId: existing.user_id, state: existing.state, reused: true };
      const userId = newUserId();
      this.sql.exec(
        "INSERT INTO users (user_id, label, state, request_id, created_at, updated_at) VALUES (?, ?, 'pending', ?, ?, ?)",
        userId, label, requestId, now, now,
      );
      return { userId, state: 'pending', reused: false };
    });
  }

  async markReady(userId) {
    return this.#guarded(() => {
      const result = this.sql.exec("UPDATE users SET state = 'ready', updated_at = ? WHERE user_id = ?", Date.now(), userId);
      return { ok: result.rowsWritten > 0 };
    });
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
