// VI Access v0.2 — SQLite-backed Durable Object holding ONE user's access
// state (USER / KEY / DEVICE / SESSION). Production counterpart of the local
// createDomainStore() in worker/v2/store.mjs, which stays the local adapter.
//
// Atomicity: every read-check-write runs inside one synchronous
// ctx.storage.transactionSync() with no `await` inside. All async work
// (SHA-256 digests, HMAC tag, fresh random tokens) is done BEFORE the
// transaction, because input gates only protect storage operations, not
// arbitrary awaits. No JavaScript Mutex is involved.
//
// Fail closed: a schema fault, a broken invariant, missing config or any
// storage error rejects the call with the generic `storage_unavailable`;
// callers must treat that as "deny". Raw keys and tokens are never stored or
// logged — only SHA-256 digests are persisted, and nothing here logs at all.
import { DurableObject } from 'cloudflare:workers';
import { randomToken, sha256Hex } from '../../auth.mjs';
import { migrate, assertSchema } from './schema.mjs';
import {
  constantTimeEqual, formatKey, formatSessionToken, hasValidTag, isDeviceToken, isUserId,
  newSecret, parseKey, parseSessionToken, routingTag,
} from './keyFormat.mjs';

// Development defaults only — NOT an approved production policy (same values
// as the local store). Overridable per environment via vars.
const DEFAULT_SESSION_IDLE_TTL_SECONDS = 60 * 30;
const DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS = 60 * 60 * 12;
const DEFAULT_SESSION_TOUCH_INTERVAL_SECONDS = 60;
const MAX_LABEL_LENGTH = 200;

const invalidKey = () => ({ ok: false, reason: 'invalid_key' });
const isValidTtl = (seconds) => seconds === null || seconds === undefined || (Number.isInteger(seconds) && seconds > 0);
const toIso = (ms) => (ms === null || ms === undefined ? null : new Date(ms).toISOString());

function positiveInt(env, name, fallback) {
  const raw = env?.[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) throw new Error('config_invalid');
  return value;
}

function publicUser(row) {
  return {
    userId: row.user_id,
    label: row.label,
    status: row.status,
    activeSessionId: row.active_session_id,
    keyVersion: row.key_version,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function publicKey(row) {
  return {
    keyId: row.key_id,
    version: row.version,
    status: row.status,
    claimedAt: toIso(row.claimed_at),
    expiresAt: toIso(row.expires_at),
    createdAt: toIso(row.created_at),
  };
}

function publicSession(row) {
  return {
    sessionId: row.session_id,
    deviceId: row.device_id,
    status: row.status,
    createdAt: toIso(row.created_at),
    lastSeenAt: toIso(row.last_seen_at),
    expiresAt: toIso(row.expires_at),
  };
}

export class AccessUser extends DurableObject {
  #fault = null;

  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    ctx.blockConcurrencyWhile(async () => {
      try {
        ctx.storage.transactionSync(() => migrate(this.sql));
      } catch {
        this.#fault = 'schema';
      }
    });
  }

  // Clock seam, overridden only by the test subclass.
  now() {
    return Date.now();
  }

  // ---- RPC surface -------------------------------------------------------

  // options: { keyTtlSeconds } (relative to now) or { keyExpiresAt } — an exact
  // absolute deadline in ms, used by the Admin Worker so a key created on a
  // retry or recovery ends exactly when the original request said (M-06 /
  // B4-F01). A deadline that has already passed mints nothing.
  async init(userId, label, options) {
    const { keyTtlSeconds = null, keyExpiresAt = null } = options ?? {};
    return this.#guarded(async () => {
      if (keyExpiresAt !== null && (keyTtlSeconds !== null || !Number.isInteger(keyExpiresAt) || keyExpiresAt <= 0)) {
        return { ok: false, reason: 'invalid_ttl' };
      }
      if (!isUserId(userId)) return { ok: false, reason: 'invalid_user_id' };
      if (typeof label !== 'string' || !label.trim() || label.length > MAX_LABEL_LENGTH) {
        return { ok: false, reason: 'invalid_label' };
      }
      if (this.ctx.id.name !== undefined && this.ctx.id.name !== 'user:' + userId) {
        return { ok: false, reason: 'routing_mismatch' };
      }
      if (!isValidTtl(keyTtlSeconds)) return { ok: false, reason: 'invalid_ttl' };
      const keyTtlMs = this.#ttlMs(keyTtlSeconds);
      const tag = await routingTag(this.#config().routingSecret, userId);
      const rawKey = formatKey(userId, tag, newSecret());
      const digest = await sha256Hex(rawKey);
      const keyId = randomToken(12);

      return this.#tx(() => {
        // F02: the clock that decides the deadline is read here, inside the
        // synchronous transaction — not before the awaits above.
        const now = this.now();
        if (this.#userRow()) return { ok: false, reason: 'already_initialized' };
        if (keyExpiresAt !== null && keyExpiresAt <= now) return { ok: false, reason: 'key_ttl_elapsed' };
        this.sql.exec(
          `INSERT INTO user (user_id, label, status, active_session_id, key_version, created_at, updated_at)
           VALUES (?, ?, 'active', NULL, 1, ?, ?)`,
          userId, label.trim(), now, now,
        );
        const expiresAt = keyExpiresAt ?? (keyTtlMs === null ? null : now + keyTtlMs);
        this.#insertKey(keyId, 1, digest, expiresAt, now);
        return {
          ok: true,
          rawKey, // shown once to the OWNER; never stored
          user: publicUser(this.#userRow()),
          key: publicKey(this.#keyRow(keyId)),
        };
      });
    });
  }

  // Unified claim-or-login, same semantics as createDomainStore().authenticate().
  async authenticate(rawKey, deviceToken = null) {
    return this.#guarded(async () => {
      const parsed = parseKey(rawKey);
      const self = this.#userRow();
      if (!parsed || !self || parsed.userId !== self.user_id) return invalidKey();
      if (!(await hasValidTag(this.#config().routingSecret, parsed.userId, parsed.tag))) return invalidKey();

      const keyDigest = await sha256Hex(rawKey);
      const presentedDeviceDigest = isDeviceToken(deviceToken) ? await sha256Hex(deviceToken) : null;
      const fresh = {
        deviceId: randomToken(12),
        deviceToken: newSecret(),
        sessionId: randomToken(12),
        sessionToken: formatSessionToken(parsed.userId, parsed.tag, newSecret()),
      };
      fresh.deviceDigest = await sha256Hex(fresh.deviceToken);
      fresh.sessionDigest = await sha256Hex(fresh.sessionToken);
      const now = this.now();
      const { absoluteMs } = this.#config();

      return this.#tx(() => {
        const user = this.#userRow();
        if (!user || user.status !== 'active') return invalidKey();

        const live = this.sql.exec("SELECT * FROM key WHERE status IN ('unused', 'claimed')").toArray();
        if (live.length > 1) throw new Error('state_invariant');
        const key = live[0];
        if (!key || !constantTimeEqual(key.digest, keyDigest)) return invalidKey();
        if (key.expires_at !== null && now > key.expires_at) {
          this.sql.exec("UPDATE key SET status = 'expired' WHERE key_id = ?", key.key_id);
          return invalidKey();
        }

        if (key.status === 'unused') {
          // CLAIM — exactly one caller wins: a concurrent second caller's
          // transaction runs after this one commits and sees 'claimed'.
          this.sql.exec('DELETE FROM device');
          this.sql.exec('INSERT INTO device (device_id, digest, bound_at) VALUES (?, ?, ?)', fresh.deviceId, fresh.deviceDigest, now);
          this.sql.exec("UPDATE key SET status = 'claimed', claimed_at = ? WHERE key_id = ?", now, key.key_id);
          const expiresAt = this.#startSession(fresh, fresh.deviceId, now, absoluteMs, key.expires_at);
          return { ok: true, claimed: true, userId: user.user_id, deviceToken: fresh.deviceToken, sessionToken: fresh.sessionToken, expiresAt };
        }

        // REPEAT LOGIN — must come from the device bound at claim time.
        const devices = this.sql.exec('SELECT * FROM device').toArray();
        if (devices.length > 1) throw new Error('state_invariant');
        const device = devices[0];
        if (!device || !presentedDeviceDigest || !constantTimeEqual(device.digest, presentedDeviceDigest)) {
          return { ok: false, reason: 'device_mismatch' };
        }
        const expiresAt = this.#startSession(fresh, device.device_id, now, absoluteMs, key.expires_at);
        return { ok: true, claimed: false, userId: user.user_id, deviceToken, sessionToken: fresh.sessionToken, expiresAt };
      });
    });
  }

  // Returns the session (no secrets) if it is the user's single active,
  // unexpired session, else null. Refreshes last_seen_at at most once per
  // touch interval so most checks are read-only.
  //
  // P2.6: a session never outlives the key it was opened with. Its absolute
  // deadline is capped at the key's at login (#startSession), and every check
  // also requires the user's one live key to still be claimed and unexpired —
  // so an expired, revoked or reset key ends the session on the next request
  // even if something left the session row active.
  async validateSession(sessionToken) {
    return this.#guarded(async () => {
      const parsed = parseSessionToken(sessionToken);
      const self = this.#userRow();
      if (!parsed || !self || parsed.userId !== self.user_id) return null;
      if (!(await hasValidTag(this.#config().routingSecret, parsed.userId, parsed.tag))) return null;
      const digest = await sha256Hex(sessionToken);
      const now = this.now();
      const { idleMs, touchMs } = this.#config();

      return this.#tx(() => {
        const user = this.#userRow();
        const session = this.sql.exec('SELECT * FROM session WHERE digest = ?', digest).toArray()[0];
        if (!user || !session || session.status !== 'active') return null;
        if (user.status !== 'active' || user.active_session_id !== session.session_id) return null;
        const live = this.sql.exec("SELECT key_id, status, expires_at FROM key WHERE status IN ('unused', 'claimed')").toArray();
        if (live.length > 1) throw new Error('state_invariant');
        const key = live[0];
        const keyExpired = key !== undefined && key.expires_at !== null && now > key.expires_at;
        if (keyExpired) this.sql.exec("UPDATE key SET status = 'expired' WHERE key_id = ?", key.key_id);
        if (!key || key.status !== 'claimed' || keyExpired || now > session.expires_at || now - session.last_seen_at > idleMs) {
          this.sql.exec("UPDATE session SET status = 'expired' WHERE session_id = ?", session.session_id);
          this.sql.exec('UPDATE user SET active_session_id = NULL, updated_at = ? WHERE active_session_id = ?', now, session.session_id);
          return null;
        }
        if (now - session.last_seen_at >= touchMs) {
          this.sql.exec('UPDATE session SET last_seen_at = ? WHERE session_id = ?', now, session.session_id);
          session.last_seen_at = now;
        }
        return { userId: user.user_id, ...publicSession(session) };
      });
    });
  }

  async logout(sessionToken) {
    return this.#guarded(async () => {
      const parsed = parseSessionToken(sessionToken);
      const self = this.#userRow();
      if (!parsed || !self || parsed.userId !== self.user_id) return { ok: false };
      const digest = await sha256Hex(sessionToken);
      const now = this.now();
      return this.#tx(() => {
        const session = this.sql.exec("SELECT session_id FROM session WHERE digest = ? AND status = 'active'", digest).toArray()[0];
        if (!session) return { ok: false };
        this.sql.exec("UPDATE session SET status = 'logged_out' WHERE session_id = ?", session.session_id);
        this.sql.exec('UPDATE user SET active_session_id = NULL, updated_at = ? WHERE active_session_id = ?', now, session.session_id);
        return { ok: true };
      });
    });
  }

  async revokeSession() {
    return this.#guarded(async () => {
      const now = this.now();
      return this.#tx(() => ({ ok: this.#revokeActiveSession(now) }));
    });
  }

  async revokeKey(keyId) {
    return this.#guarded(async () => {
      const now = this.now();
      return this.#tx(() => {
        const result = this.sql.exec("UPDATE key SET status = 'revoked' WHERE key_id = ? AND status != 'revoked'", keyId);
        if (result.rowsWritten === 0) return { ok: false };
        this.#revokeActiveSession(now);
        return { ok: true };
      });
    });
  }

  async resetDevice() {
    return this.#guarded(async () => {
      const now = this.now();
      return this.#tx(() => {
        if (!this.#userRow()) return { ok: false };
        this.#revokeActiveSession(now);
        this.sql.exec('DELETE FROM device');
        // Allow exactly one new claim: the claimed key returns to 'unused'.
        this.sql.exec("UPDATE key SET status = 'unused', claimed_at = NULL WHERE status = 'claimed'");
        return { ok: true };
      });
    });
  }

  // Compare-and-swap on key_version: a stale or concurrent replace is
  // rejected instead of minting a second "latest" key.
  async replaceKey(options) {
    const { expectedKeyVersion, ttlSeconds = null } = options ?? {};
    return this.#guarded(async () => {
      if (!Number.isInteger(expectedKeyVersion)) return { ok: false, reason: 'version_required' };
      if (!isValidTtl(ttlSeconds)) return { ok: false, reason: 'invalid_ttl' };
      const self = this.#userRow();
      if (!self) return { ok: false, reason: 'user_not_found' };
      const keyTtlMs = this.#ttlMs(ttlSeconds);
      const tag = await routingTag(this.#config().routingSecret, self.user_id);
      const rawKey = formatKey(self.user_id, tag, newSecret());
      const digest = await sha256Hex(rawKey);
      const keyId = randomToken(12);

      return this.#tx(() => {
        // F02: read inside the synchronous transaction, so the deadline is
        // judged at the moment the new key is actually written.
        const now = this.now();
        const user = this.#userRow();
        if (user.key_version !== expectedKeyVersion) return { ok: false, reason: 'version_conflict' };
        // P2.4-C M-06: a replacement never outlives the key it replaces. The
        // newest key's absolute deadline is inherited exactly (unlimited stays
        // unlimited); a past deadline refuses the replacement outright; an
        // explicit ttlSeconds can only shorten it. Decided here, in the same
        // transaction as the version check and the write.
        const previous = this.sql.exec('SELECT expires_at FROM key ORDER BY version DESC LIMIT 1').toArray()[0];
        const inherited = previous?.expires_at ?? null;
        if (inherited !== null && now >= inherited) return { ok: false, reason: 'key_expired' };
        const requested = keyTtlMs === null ? null : now + keyTtlMs;
        const expiresAt = inherited === null ? requested : (requested === null ? inherited : Math.min(inherited, requested));
        const version = user.key_version + 1;
        this.sql.exec("UPDATE key SET status = 'revoked' WHERE status != 'revoked'");
        this.#revokeActiveSession(now);
        this.#insertKey(keyId, version, digest, expiresAt, now);
        this.sql.exec('UPDATE user SET key_version = ?, updated_at = ? WHERE user_id = ?', version, now, user.user_id);
        return { ok: true, rawKey, key: publicKey(this.#keyRow(keyId)) };
      });
    });
  }

  async setStatus(status) {
    return this.#guarded(async () => {
      if (status !== 'active' && status !== 'disabled') return { ok: false, reason: 'invalid_status' };
      const now = this.now();
      return this.#tx(() => {
        const user = this.#userRow();
        if (!user) return { ok: false, reason: 'user_not_found' };
        this.sql.exec('UPDATE user SET status = ?, updated_at = ? WHERE user_id = ?', status, now, user.user_id);
        if (status === 'disabled') this.#revokeActiveSession(now);
        return { ok: true, user: publicUser(this.#userRow()) };
      });
    });
  }

  // OWNER view of this user. Digests are never returned.
  async getState() {
    return this.#guarded(async () => this.#tx(() => {
      const user = this.#userRow();
      if (!user) return null;
      const keys = this.sql.exec('SELECT * FROM key ORDER BY version').toArray().map(publicKey);
      const device = this.sql.exec('SELECT device_id, bound_at FROM device').toArray()[0];
      const session = user.active_session_id
        ? this.sql.exec('SELECT * FROM session WHERE session_id = ?', user.active_session_id).toArray()[0]
        : null;
      const lastLogin = this.sql.exec('SELECT MAX(created_at) AS at FROM session').toArray()[0].at;
      return {
        user: publicUser(user),
        keys,
        device: device ? { deviceId: device.device_id, boundAt: toIso(device.bound_at), deviceKind: 'opaque_cookie' } : null,
        session: session ? publicSession(session) : null,
        lastLoginAt: toIso(lastLogin),
      };
    }));
  }

  // ---- internals ---------------------------------------------------------

  async #guarded(fn) {
    try {
      if (this.#fault) throw new Error(this.#fault);
      return await fn();
    } catch {
      // One generic error, never the underlying message: callers deny.
      throw new Error('storage_unavailable');
    }
  }

  #tx(fn) {
    return this.ctx.storage.transactionSync(() => {
      assertSchema(this.sql);
      return fn();
    });
  }

  #config() {
    const routingSecret = this.env?.ROUTING_SECRET;
    if (typeof routingSecret !== 'string' || routingSecret.length < 32) throw new Error('routing_secret_missing');
    return {
      routingSecret,
      idleMs: positiveInt(this.env, 'SESSION_IDLE_TTL_SECONDS', DEFAULT_SESSION_IDLE_TTL_SECONDS) * 1000,
      absoluteMs: positiveInt(this.env, 'SESSION_ABSOLUTE_TTL_SECONDS', DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS) * 1000,
      touchMs: positiveInt(this.env, 'SESSION_TOUCH_INTERVAL_SECONDS', DEFAULT_SESSION_TOUCH_INTERVAL_SECONDS) * 1000,
    };
  }

  #ttlMs(seconds) {
    if (seconds === null || seconds === undefined) return null;
    if (!Number.isInteger(seconds) || seconds <= 0) throw new Error('invalid_ttl');
    return seconds * 1000;
  }

  #userRow() {
    assertSchema(this.sql);
    const users = this.sql.exec('SELECT * FROM user').toArray();
    if (users.length > 1) throw new Error('state_invariant');
    return users[0] ?? null;
  }

  #keyRow(keyId) {
    return this.sql.exec('SELECT * FROM key WHERE key_id = ?', keyId).toArray()[0];
  }

  #insertKey(keyId, version, digest, expiresAt, now) {
    this.sql.exec(
      `INSERT INTO key (key_id, version, digest, status, claimed_at, expires_at, created_at)
       VALUES (?, ?, ?, 'unused', NULL, ?, ?)`,
      keyId, version, digest, expiresAt, now,
    );
  }

  #startSession(fresh, deviceId, now, absoluteMs, keyExpiresAt) {
    // Single active session: any previous one is replaced in this same transaction.
    this.sql.exec("UPDATE session SET status = 'replaced' WHERE status = 'active'");
    // P2.6: never past the key's own deadline (null = the key does not expire).
    const expiresAt = keyExpiresAt === null ? now + absoluteMs : Math.min(now + absoluteMs, keyExpiresAt);
    this.sql.exec(
      `INSERT INTO session (session_id, digest, device_id, status, created_at, last_seen_at, expires_at)
       VALUES (?, ?, ?, 'active', ?, ?, ?)`,
      fresh.sessionId, fresh.sessionDigest, deviceId, now, now, expiresAt,
    );
    this.sql.exec('UPDATE user SET active_session_id = ?, updated_at = ?', fresh.sessionId, now);
    return toIso(expiresAt);
  }

  #revokeActiveSession(now) {
    const result = this.sql.exec("UPDATE session SET status = 'revoked' WHERE status = 'active'");
    this.sql.exec('UPDATE user SET active_session_id = NULL, updated_at = ?', now);
    return result.rowsWritten > 0;
  }
}
