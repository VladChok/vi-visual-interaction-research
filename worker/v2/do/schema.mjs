// SQLite schema for the AccessUser Durable Object — one object holds exactly
// one user (USER / KEY / DEVICE / SESSION), so `user` has at most one row.
//
// Raw access keys, session tokens and device tokens are never stored: only
// their SHA-256 digests. Timestamps are integer milliseconds since the epoch.
//
// Migrations are additive and versioned in `meta.schema_version`. A version
// newer than this code understands, or an unreadable one, is treated as a
// fault and the object fails closed (see AccessUser.mjs).

export const SCHEMA_VERSION = 1;

const DDL_V1 = `
CREATE TABLE IF NOT EXISTS user (
  user_id           TEXT PRIMARY KEY,
  label             TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
  active_session_id TEXT,
  key_version       INTEGER NOT NULL,
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS key (
  key_id     TEXT PRIMARY KEY,
  version    INTEGER NOT NULL,
  digest     TEXT NOT NULL UNIQUE,
  status     TEXT NOT NULL CHECK (status IN ('unused', 'claimed', 'revoked', 'expired')),
  claimed_at INTEGER,
  expires_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS device (
  device_id TEXT PRIMARY KEY,
  digest    TEXT NOT NULL UNIQUE,
  bound_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS session (
  session_id   TEXT PRIMARY KEY,
  digest       TEXT NOT NULL UNIQUE,
  device_id    TEXT NOT NULL,
  status       TEXT NOT NULL CHECK (status IN ('active', 'replaced', 'revoked', 'expired', 'logged_out')),
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS session_status ON session (status);
`;

export class SchemaFault extends Error {}

// Returns the stored schema version, or null for a brand-new (empty) object.
export function readSchemaVersion(sql) {
  const hasMeta = sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").toArray().length > 0;
  if (!hasMeta) return null;
  const rows = sql.exec("SELECT v FROM meta WHERE k = 'schema_version'").toArray();
  if (rows.length === 0) return null;
  const version = Number(rows[0].v);
  if (!Number.isInteger(version) || version < 1) throw new SchemaFault('schema_unreadable');
  return version;
}

// Must run inside ctx.storage.transactionSync(): either the whole schema
// lands with its version row, or nothing does.
export function migrate(sql) {
  const version = readSchemaVersion(sql);
  if (version === SCHEMA_VERSION) return;
  if (version !== null && version > SCHEMA_VERSION) throw new SchemaFault('schema_too_new');
  sql.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
  sql.exec(DDL_V1);
  sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES ('schema_version', ?)", String(SCHEMA_VERSION));
}

// Cheap per-call check that the schema is still the one this code expects.
export function assertSchema(sql) {
  if (readSchemaVersion(sql) !== SCHEMA_VERSION) throw new SchemaFault('schema_mismatch');
}
