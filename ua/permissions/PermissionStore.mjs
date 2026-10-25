// UA-2b — SQLite-backed Durable Object holding the whole UA permission policy
// as immutable versions plus a head pointer (UA-2b DESIGN R1). One object,
// named `policy`. Only the Permission Worker (worker.mjs) binds this class;
// every other Worker reaches it through PermissionReader / PermissionWriter.
//
// Atomicity: every read-check-write runs inside one synchronous
// ctx.storage.transactionSync() with no `await` inside, as in AccessUser.
// All async work (SHA-256, HMAC verification) happens BEFORE the
// transaction; the transaction re-reads everything it decides on.
//
// Fail closed: an empty store, a schema fault, a digest mismatch, missing
// write config or any storage error rejects the call with the one generic
// `permissions_unavailable`. There is no cache, no fallback copy and no
// default policy: every snapshot() is read from SQLite.
import { DurableObject } from 'cloudflare:workers';
import {
  CHANGE_RETENTION_MS, CLOCK_SKEW_MS, MAX_CHANGE_ROWS, MAX_ENVELOPE_LIFETIME_MS, MAX_LIST_LIMIT, MIN_RETAINED_VERSIONS, REFUSALS, RETAINED_VERSIONS, UNAVAILABLE,
  fingerprintInput, isActor, isFresh, isStoreId, parseEnvelope, parseWriteKeys, permissionVersionProblems, sha256Hex,
  validateDocument, verifyEnvelope,
} from './core.mjs';
import { assertSchema, migrate, readPolicyHighWater, writePolicyHighWater } from './schema.mjs';

export const OBJECT_NAME = 'policy';

if (!(Number.isInteger(RETAINED_VERSIONS) && RETAINED_VERSIONS >= MIN_RETAINED_VERSIONS)) throw new Error('retention_invalid');

const refused = (reason, extra = {}) => ({ ok: false, reason, ...extra });
const isPlainObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)
  && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);

export class UaPermissionStore extends DurableObject {
  #sql;
  #fault = null;

  constructor(ctx, env) {
    super(ctx, env);
    this.#sql = ctx.storage.sql;
    ctx.blockConcurrencyWhile(async () => {
      try {
        ctx.storage.transactionSync(() => migrate(this.#sql));
      } catch {
        this.#fault = 'schema';
      }
    });
  }

  // ---- RPC surface (reached only through worker.mjs entrypoints) --------

  // → { policyVersion, document, digest } of the head, always one whole,
  // digest-checked version. Empty store → throws (callers deny).
  async snapshot() {
    return this.#guarded(async () => {
      const row = this.#tx(() => this.#headRow());
      if (row === null) throw new Error('no_policy');
      const document = await this.#verified(row);
      return { policyVersion: row.policy_version, document, digest: row.digest };
    });
  }

  // → head policyVersion, or 0 for an empty store.
  async currentVersion() {
    return this.#guarded(async () => this.#tx(() => this.#headRow()?.policy_version ?? 0));
  }

  // → { policyVersion, document, digest, createdAt, actor, changeId } of a
  // retained version, or null.
  async getVersion(policyVersion) {
    return this.#guarded(async () => {
      if (!Number.isSafeInteger(policyVersion) || policyVersion < 1) throw new Error('invalid_request');
      const row = this.#tx(() => this.#sql.exec(
        'SELECT p.policy_version, p.document, p.digest, p.created_at, p.change_id, c.actor FROM policy_version p JOIN change c ON c.change_id = p.change_id WHERE p.policy_version = ?',
        policyVersion,
      ).toArray()[0] ?? null);
      if (row === null) return null;
      const document = await this.#verified(row);
      return { policyVersion: row.policy_version, document, digest: row.digest, createdAt: row.created_at, actor: row.actor, changeId: row.change_id };
    });
  }

  // → retained version metadata, newest first, no documents.
  async listVersions(options = {}) {
    return this.#guarded(async () => {
      if (!isPlainObject(options)) throw new Error('invalid_request');
      const limit = options.limit ?? 20;
      const before = options.before ?? Number.MAX_SAFE_INTEGER;
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_LIST_LIMIT) throw new Error('invalid_request');
      if (!Number.isSafeInteger(before) || before < 1) throw new Error('invalid_request');
      return this.#tx(() => this.#sql.exec(
        'SELECT p.policy_version, p.digest, p.byte_length, p.created_at, p.change_id, c.actor FROM policy_version p JOIN change c ON c.change_id = p.change_id WHERE p.policy_version < ? ORDER BY p.policy_version DESC LIMIT ?',
        before, limit,
      ).toArray().map((r) => ({
        policyVersion: r.policy_version, digest: r.digest, byteLength: r.byte_length, createdAt: r.created_at, actor: r.actor, changeId: r.change_id,
      })));
    });
  }

  // replace(document, expectedPolicyVersion, { envelope }) — compare-and-swap
  // of the whole document, authorised by a signed write envelope (R1 6a) and
  // idempotent per changeId (R1 6b).
  //   accepted → { ok: true, policyVersion, digest, replayed }
  //   refused  → { ok: false, reason, currentVersion?, replayed? }, nothing written
  //              except the change row for an authenticated decision.
  async replace(document, expectedPolicyVersion, options) {
    return this.#guarded(async () => {
      const config = this.#writeConfig();

      // 1. Validate outside storage. A refusal here is decided in step 3.
      const { canonical, refusal } = validateDocument(document);
      // Not JSON data at all: no digest exists for an envelope to bind.
      if (canonical === null) return refused(REFUSALS.ENVELOPE_INVALID);
      const digest = await sha256Hex(canonical);
      const parsed = JSON.parse(canonical);
      const documentPolicyVersion = isPlainObject(parsed) ? parsed.policyVersion : undefined;

      // 2. Verify the envelope before any storage access. Any failure is the
      // one refusal envelope_invalid, and nothing is recorded.
      const envelope = parseEnvelope(isPlainObject(options) ? options.envelope : undefined);
      const valid = await verifyEnvelope(envelope, {
        storeId: config.storeId, actors: config.actors, keys: config.keys,
        digest, expectedPolicyVersion, documentPolicyVersion, now: Date.now(),
      });
      if (!valid) return refused(REFUSALS.ENVELOPE_INVALID);
      const fingerprint = await sha256Hex(fingerprintInput(envelope));

      // The head document the permissionVersion rule compares against,
      // digest-checked here because no hash can run inside the transaction.
      const before = this.#tx(() => this.#headRow());
      const previous = before === null ? null : { version: before.policy_version, document: await this.#verified(before) };

      // 3. One transaction decides and records.
      return this.#tx(() => this.#decide({ envelope, fingerprint, digest, canonical, parsed, refusal, previous }));
    });
  }

  // ---- internals ---------------------------------------------------------

  #decide({ envelope, fingerprint, digest, canonical, parsed, refusal, previous }) {
    const now = Date.now();
    // The deadline is judged again by a clock read inside the transaction.
    if (!isFresh(envelope, now)) return refused(REFUSALS.ENVELOPE_INVALID);

    const prior = this.#sql.exec('SELECT fingerprint, outcome, result_version, digest FROM change WHERE change_id = ?', envelope.changeId).toArray()[0];
    if (prior !== undefined) {
      if (prior.fingerprint !== fingerprint) return refused(REFUSALS.IDEMPOTENCY_CONFLICT);
      return prior.outcome === 'accepted'
        ? { ok: true, policyVersion: prior.result_version, digest: prior.digest, replayed: true }
        : refused(prior.outcome, { currentVersion: prior.result_version, replayed: true });
    }

    const head = this.#headRow();
    const current = head?.policy_version ?? 0;
    const expected = envelope.expectedPolicyVersion;
    let outcome = refusal;
    if (outcome === null && expected !== current) outcome = REFUSALS.VERSION_CONFLICT;
    if (outcome === null && parsed.policyVersion !== expected + 1) outcome = REFUSALS.VERSION_NOT_NEXT;
    if (outcome === null) {
      // The head was digest-checked before the transaction; if it moved
      // since, this decision cannot use it: fail without recording, so a
      // retry with the same changeId is decided afresh.
      if ((previous?.version ?? 0) !== current) throw new Error('head_moved');
      const highWater = new Map(this.#sql.exec('SELECT principal_id, high_water FROM principal_version').toArray().map((r) => [r.principal_id, r.high_water]));
      if (permissionVersionProblems(previous?.document ?? null, parsed, highWater).length > 0) outcome = REFUSALS.INVALID_POLICY;
    }

    if (outcome !== null) {
      this.#recordChange(envelope, fingerprint, digest, outcome, current, now);
      this.#prune(now, current);
      return refused(outcome, { currentVersion: current, replayed: false });
    }

    const next = expected + 1;
    this.#recordChange(envelope, fingerprint, digest, 'accepted', next, now);
    this.#sql.exec(
      'INSERT INTO policy_version (policy_version, document, byte_length, digest, change_id, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      next, canonical, new TextEncoder().encode(canonical).length, digest, envelope.changeId, now,
    );
    this.#sql.exec('INSERT OR REPLACE INTO head (id, policy_version, updated_at) VALUES (1, ?, ?)', next, now);
    writePolicyHighWater(this.#sql, next);
    for (const [id, entry] of Object.entries(parsed.principals)) {
      this.#sql.exec(
        'INSERT INTO principal_version (principal_id, high_water) VALUES (?, ?) ON CONFLICT (principal_id) DO UPDATE SET high_water = MAX(high_water, excluded.high_water)',
        id, entry.permissionVersion,
      );
    }
    this.#prune(now, next);
    return { ok: true, policyVersion: next, digest, replayed: false };
  }

  #recordChange(envelope, fingerprint, digest, outcome, resultVersion, now) {
    this.#sql.exec(
      'INSERT INTO change (change_id, fingerprint, actor, key_version, base_version, outcome, result_version, digest, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      envelope.changeId, fingerprint, envelope.actor, envelope.keyVersion, envelope.expectedPolicyVersion, outcome, resultVersion, digest, now,
    );
  }

  // Retention (R1 6c), inside the deciding transaction. The head and the
  // RETAINED_VERSIONS − 1 versions before it always stay. A change row goes
  // only when no retained version references it: after 30 days, or, past
  // MAX_CHANGE_ROWS, oldest first — but never while an envelope it decided
  // could still be fresh (expiresAt ≤ decided_at + skew + lifetime), so
  // pruning never reopens a replay.
  #prune(now, head) {
    if (head > 0) this.#sql.exec('DELETE FROM policy_version WHERE policy_version <= ?', head - RETAINED_VERSIONS);
    const unreferenced = 'change_id NOT IN (SELECT change_id FROM policy_version)';
    this.#sql.exec(`DELETE FROM change WHERE decided_at < ? AND ${unreferenced}`, now - CHANGE_RETENTION_MS);
    const rows = this.#sql.exec('SELECT COUNT(*) AS n FROM change').one().n;
    if (rows > MAX_CHANGE_ROWS) {
      this.#sql.exec(
        `DELETE FROM change WHERE change_id IN (SELECT change_id FROM change WHERE decided_at < ? AND ${unreferenced} ORDER BY decided_at ASC, change_id ASC LIMIT ?)`,
        now - CLOCK_SKEW_MS - MAX_ENVELOPE_LIFETIME_MS, rows - MAX_CHANGE_ROWS,
      );
    }
  }

  #headRow() {
    return this.#sql.exec(
      'SELECT p.policy_version, p.document, p.digest FROM head h JOIN policy_version p ON p.policy_version = h.policy_version WHERE h.id = 1',
    ).toArray()[0] ?? null;
  }

  // The stored text must still hash to its digest and carry its own number.
  async #verified(row) {
    if ((await sha256Hex(row.document)) !== row.digest) throw new Error('digest_mismatch');
    const document = JSON.parse(row.document);
    if (document?.policyVersion !== row.policy_version) throw new Error('version_mismatch');
    return document;
  }

  #writeConfig() {
    const storeId = this.env?.POLICY_STORE_ID;
    const actors = new Set(String(this.env?.POLICY_WRITE_ACTORS ?? '').split(',').filter((a) => a !== ''));
    const keys = parseWriteKeys(this.env?.POLICY_WRITE_KEYS);
    if (!isStoreId(storeId) || actors.size === 0 || ![...actors].every(isActor) || keys === null) throw new Error('write_config_invalid');
    return { storeId, actors, keys };
  }

  async #guarded(fn) {
    try {
      if (this.#fault) throw new Error(this.#fault);
      return await fn();
    } catch {
      // One generic error, never the underlying message: callers deny.
      throw new Error(UNAVAILABLE);
    }
  }

  // State consistency (F01), checked at the start of every transaction.
  // "Empty" is only the state of a brand-new object: no head, no version,
  // no high-water mark, no accepted change. Anything else without a head —
  // a lost head row with history left — is a fault, never a fresh start.
  // With a head, it must be the newest version and equal the policy
  // high-water mark, so a head rewound to an older version is a fault too.
  #assertConsistent() {
    const highWater = readPolicyHighWater(this.#sql);
    const head = this.#sql.exec('SELECT policy_version FROM head').toArray();
    const newest = this.#sql.exec('SELECT MAX(policy_version) AS v FROM policy_version').one().v;
    if (head.length === 0) {
      const marks = this.#sql.exec('SELECT COUNT(*) AS n FROM principal_version').one().n;
      const acceptedChanges = this.#sql.exec("SELECT COUNT(*) AS n FROM change WHERE outcome = 'accepted'").one().n;
      if (highWater !== 0 || newest !== null || marks !== 0 || acceptedChanges !== 0) throw new Error('state_inconsistent');
      return;
    }
    if (head.length !== 1 || head[0].policy_version !== highWater || newest !== highWater) throw new Error('state_inconsistent');
  }

  #tx(fn) {
    return this.ctx.storage.transactionSync(() => {
      assertSchema(this.#sql);
      this.#assertConsistent();
      return fn();
    });
  }
}
