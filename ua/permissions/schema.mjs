// SQLite schema for the UaPermissionStore Durable Object (UA-2b DESIGN R1,
// section 3). One object, named `policy`, holds the whole permission policy.
//
// - change:            one row per AUTHENTICATED write attempt, accepted or
//                      refused. It is both the idempotency record (6b) and the
//                      bounded audit log (6c): ids, versions, fingerprint,
//                      actor, key version, outcome, time. Never a document,
//                      MAC, key, token or free text.
// - policy_version:    one row per accepted version, never UPDATEd; only
//                      versions beyond the newest RETAINED_VERSIONS are pruned.
// - head:              exactly one row once initialised; absent = empty store.
// - principal_version: the highest permissionVersion ever accepted per
//                      principal, kept after removal, so it can never fall (D6).
// - meta.policy_high_water: the highest policyVersion ever accepted, so a
//                      number is never reused, even after pruning (F01).
//
// Migrations follow worker/v2/do/schema.mjs: versioned in meta, run inside
// transactionSync, and a version too new or unreadable fails closed.

export const SCHEMA_VERSION = 1;

export const OUTCOMES = Object.freeze(['accepted', 'version_conflict', 'version_not_next', 'invalid_policy', 'document_too_large']);

const DDL_V1 = `
CREATE TABLE IF NOT EXISTS change (
  change_id      TEXT PRIMARY KEY,
  fingerprint    TEXT NOT NULL CHECK (length(fingerprint) = 64),
  actor          TEXT NOT NULL,
  key_version    INTEGER NOT NULL CHECK (key_version >= 1),
  base_version   INTEGER NOT NULL CHECK (base_version >= 0),
  outcome        TEXT NOT NULL CHECK (outcome IN (${OUTCOMES.map((o) => `'${o}'`).join(', ')})),
  result_version INTEGER NOT NULL CHECK (result_version >= 0),
  digest         TEXT NOT NULL CHECK (length(digest) = 64),
  decided_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS change_decided_at ON change (decided_at);
CREATE TABLE IF NOT EXISTS policy_version (
  policy_version INTEGER PRIMARY KEY CHECK (policy_version >= 1),
  document       TEXT NOT NULL,
  byte_length    INTEGER NOT NULL CHECK (byte_length > 0),
  digest         TEXT NOT NULL CHECK (length(digest) = 64),
  change_id      TEXT NOT NULL UNIQUE REFERENCES change (change_id),
  created_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS head (
  id             INTEGER PRIMARY KEY CHECK (id = 1),
  policy_version INTEGER NOT NULL REFERENCES policy_version (policy_version),
  updated_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS principal_version (
  principal_id TEXT PRIMARY KEY,
  high_water   INTEGER NOT NULL CHECK (high_water >= 0)
);
`;

export class SchemaFault extends Error {}

// The stored schema version, or null for a brand-new (empty) object.
export function readSchemaVersion(sql) {
  const hasMeta = sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").toArray().length > 0;
  if (!hasMeta) return null;
  const rows = sql.exec("SELECT v FROM meta WHERE k = 'schema_version'").toArray();
  if (rows.length === 0) return null;
  const version = Number(rows[0].v);
  if (!Number.isInteger(version) || version < 1) throw new SchemaFault('schema_unreadable');
  return version;
}

// Must run inside ctx.storage.transactionSync(): the whole schema lands with
// its version row, or nothing does.
export function migrate(sql) {
  const version = readSchemaVersion(sql);
  if (version === SCHEMA_VERSION) return;
  if (version !== null && version > SCHEMA_VERSION) throw new SchemaFault('schema_too_new');
  sql.exec('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)');
  sql.exec(DDL_V1);
  sql.exec("INSERT OR IGNORE INTO meta (k, v) VALUES ('policy_high_water', '0')");
  sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES ('schema_version', ?)", String(SCHEMA_VERSION));
}

// The highest policyVersion ever accepted (meta.policy_high_water). It only
// rises, in the same transaction as the version it records, and is never
// pruned: a number is never handed out twice. Missing or unreadable → fault.
export function readPolicyHighWater(sql) {
  const rows = sql.exec("SELECT v FROM meta WHERE k = 'policy_high_water'").toArray();
  const value = rows.length === 1 && /^(0|[1-9][0-9]{0,14})$/.test(rows[0].v) ? Number(rows[0].v) : NaN;
  if (!Number.isSafeInteger(value)) throw new SchemaFault('policy_high_water_unreadable');
  return value;
}

export function writePolicyHighWater(sql, value) {
  sql.exec("UPDATE meta SET v = ? WHERE k = 'policy_high_water'", String(value));
}

// Cheap per-call check that the schema is still the one this code expects.
export function assertSchema(sql) {
  if (readSchemaVersion(sql) !== SCHEMA_VERSION) throw new SchemaFault('schema_mismatch');
}
