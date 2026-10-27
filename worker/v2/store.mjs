// VI Access v0.2 domain store: USER / KEY / DEVICE / SESSION with an atomic
// claim-or-login operation and single-active-session enforcement.
//
// This module is additive and self-contained — it does not import from or
// modify the v0.1 worker/*.mjs files (other than reusing the pure, stateless
// crypto helpers in worker/auth.mjs). v0.1's gate keeps running unmodified.
//
// Production target (per the accepted architecture): Cloudflare Durable
// Objects, where a single DO instance already serializes access to itself —
// see worker/v2/store.doStub.mjs. The Mutex below is a LOCAL STAND-IN for
// that guarantee, needed only because this pass runs on plain Node without
// a deployed DO. It must not be read as a simulation of DO's distributed
// behaviour — it only serializes calls within this one process.
//
// Workers KV is deliberately NOT used here as authoritative storage: KV's
// eventual consistency cannot give the atomic claim / immediate
// session-replacement guarantees this design requires.
import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex, randomToken } from '../auth.mjs';

// Development defaults only — NOT an approved production policy. Override
// via createDomainStore(backend, { sessionIdleTtlSeconds, sessionAbsoluteTtlSeconds }).
export const DEV_DEFAULT_SESSION_IDLE_TTL_SECONDS = 60 * 30; // 30 minutes
export const DEV_DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS = 60 * 60 * 12; // 12 hours

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// Serializes all mutating store operations against one backend instance.
class Mutex {
  constructor() {
    this._tail = Promise.resolve();
  }
  run(fn) {
    const run = this._tail.then(fn, fn);
    this._tail = run.then(() => {}, () => {});
    return run;
  }
}

function emptyTables() {
  return { users: {}, keys: {}, devices: {}, sessions: {} };
}

export function createMemoryBackend() {
  let tables = emptyTables();
  return {
    async read() { return structuredClone(tables); },
    async write(next) { tables = next; },
  };
}

export function createFileBackend(filePath) {
  return {
    async read() {
      try { return JSON.parse(fs.readFileSync(filePath, 'utf8')); } catch { return emptyTables(); }
    },
    async write(tables) {
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      fs.writeFileSync(filePath, JSON.stringify(tables, null, 2));
    },
  };
}

// TEST-ONLY HELPER. Wraps a backend with an artificial async gap between
// read and write, so a concurrency test can prove the Mutex actually closes
// the race window (without this, a backend with real async I/O could let
// two concurrent claims both observe "unused" before either writes
// "claimed"). Never used by any real runtime path.
export function withArtificialDelay(backend, delayMs) {
  return {
    async read() { await sleep(delayMs); return backend.read(); },
    async write(tables) { await sleep(delayMs); return backend.write(tables); },
  };
}

export function createDomainStore(backend, options = {}) {
  const {
    sessionIdleTtlSeconds = DEV_DEFAULT_SESSION_IDLE_TTL_SECONDS,
    sessionAbsoluteTtlSeconds = DEV_DEFAULT_SESSION_ABSOLUTE_TTL_SECONDS,
    keyTtlSeconds = null, // null = keys never expire unless the caller overrides
  } = options;

  const mutex = new Mutex();

  async function mutate(fn) {
    return mutex.run(async () => {
      const tables = await backend.read();
      const result = await fn(tables);
      await backend.write(tables);
      return result;
    });
  }

  async function read(fn) {
    const tables = await backend.read();
    return fn(tables);
  }

  // P2.6, same rule as the AccessUser object: a session never outlives the
  // key it was opened with (keyExpiresAt null = the key does not expire).
  function startSession(tables, user, deviceId, keyExpiresAt = null) {
    if (user.activeSessionId) {
      const previous = tables.sessions[user.activeSessionId];
      if (previous && previous.status === 'active') previous.status = 'replaced';
    }
    const sessionId = randomToken(32);
    const now = new Date().toISOString();
    const absolute = Date.now() + sessionAbsoluteTtlSeconds * 1000;
    const session = {
      sessionId,
      userId: user.userId,
      deviceId,
      createdAt: now,
      lastSeenAt: now,
      expiresAt: new Date(keyExpiresAt === null ? absolute : Math.min(absolute, new Date(keyExpiresAt).getTime())).toISOString(),
      status: 'active',
    };
    tables.sessions[sessionId] = session;
    user.activeSessionId = sessionId;
    user.updatedAt = now;
    return session;
  }

  // A user's key version, as in the AccessUser object. Records created before
  // P2.4-C-FINAL carry no keyVersion; theirs is the number of keys minted so
  // far (derived on read, never written back until the next replacement).
  function keyVersionOf(tables, user) {
    if (Number.isInteger(user.keyVersion)) return user.keyVersion;
    return Object.values(tables.keys).filter(k => k.userId === user.userId).length;
  }

  async function mintKey(tables, userId, ttlSecondsOverride, fixed = {}) {
    const rawKey = randomToken(24);
    const digest = await sha256Hex(rawKey);
    const keyId = randomToken(12);
    const ttl = ttlSecondsOverride ?? keyTtlSeconds;
    const expiresAt = 'expiresAt' in fixed
      ? fixed.expiresAt
      : (ttl === null ? null : new Date(Date.now() + ttl * 1000).toISOString());
    const record = { keyId, userId, digest, status: 'unused', claimedAt: null, expiresAt, createdAt: new Date().toISOString() };
    tables.keys[keyId] = record;
    return { rawKey, keyRecord: { ...record } };
  }

  function revokeUserActiveSession(tables, user) {
    if (user.activeSessionId) {
      const session = tables.sessions[user.activeSessionId];
      if (session && session.status === 'active') session.status = 'revoked';
      user.activeSessionId = null;
    }
  }

  return {
    // keyTtlSeconds (P2.6) overrides the store default for this one key.
    async createUser(label, { keyTtlSeconds: ttlOverride } = {}) {
      return mutate(async (t) => {
        const userId = randomToken(12);
        const now = new Date().toISOString();
        t.users[userId] = { userId, label, status: 'active', activeSessionId: null, keyVersion: 1, createdAt: now, updatedAt: now };
        const { rawKey, keyRecord } = await mintKey(t, userId, ttlOverride);
        return { user: { ...t.users[userId] }, rawKey, key: keyRecord };
      });
    },

    async getUser(userId) {
      return read((t) => (t.users[userId] ? { ...t.users[userId], keyVersion: keyVersionOf(t, t.users[userId]) } : null));
    },

    async listUsers() {
      return read((t) => Object.values(t.users).map(u => ({ ...u, keyVersion: keyVersionOf(t, u) })));
    },

    async getKeysForUser(userId) {
      return read((t) => Object.values(t.keys).filter(k => k.userId === userId).map(k => ({ ...k })));
    },

    async getDeviceForUser(userId) {
      return read((t) => {
        const device = Object.values(t.devices).find(d => d.userId === userId);
        return device ? { ...device } : null;
      });
    },

    async getSession(sessionId) {
      return read((t) => (t.sessions[sessionId] ? { ...t.sessions[sessionId] } : null));
    },

    // Unified claim-or-login. The caller passes the device id from the
    // request's device cookie, if any.
    async authenticate(rawKey, { deviceId: existingDeviceId } = {}) {
      return mutate(async (t) => {
        if (!rawKey) return { ok: false, reason: 'invalid_key' };
        const digest = await sha256Hex(rawKey);
        const keyRecord = Object.values(t.keys).find(k => k.digest === digest);
        if (!keyRecord) return { ok: false, reason: 'invalid_key' };
        if (keyRecord.status === 'revoked') return { ok: false, reason: 'invalid_key' };
        if (keyRecord.expiresAt && Date.now() > new Date(keyRecord.expiresAt).getTime()) {
          return { ok: false, reason: 'invalid_key' };
        }
        const user = t.users[keyRecord.userId];
        if (!user || user.status !== 'active') return { ok: false, reason: 'invalid_key' };

        if (keyRecord.status === 'unused') {
          // CLAIM — exactly one caller can win this for a given key, because
          // this whole read-check-write runs inside the Mutex.
          for (const [id, d] of Object.entries(t.devices)) {
            if (d.userId === user.userId) delete t.devices[id]; // enforce "one device per user" even after reset/replace
          }
          const deviceId = randomToken(24);
          const now = new Date().toISOString();
          t.devices[deviceId] = { deviceId, userId: user.userId, boundAt: now, deviceKind: 'opaque_cookie' };
          keyRecord.status = 'claimed';
          keyRecord.claimedAt = now;
          const session = startSession(t, user, deviceId, keyRecord.expiresAt);
          return { ok: true, claimed: true, userId: user.userId, deviceId, sessionId: session.sessionId, expiresAt: session.expiresAt };
        }

        if (keyRecord.status === 'claimed') {
          // REPEAT LOGIN — must come from the device bound at claim time.
          const device = Object.values(t.devices).find(d => d.userId === user.userId);
          if (!device || !existingDeviceId || device.deviceId !== existingDeviceId) {
            return { ok: false, reason: 'device_mismatch' };
          }
          const session = startSession(t, user, device.deviceId, keyRecord.expiresAt);
          return { ok: true, claimed: false, userId: user.userId, deviceId: device.deviceId, sessionId: session.sessionId, expiresAt: session.expiresAt };
        }

        return { ok: false, reason: 'invalid_key' };
      });
    },

    async validateSession(sessionId) {
      return read((t) => {
        const session = t.sessions[sessionId];
        if (!session) return null;
        if (session.status !== 'active') return null;
        const now = Date.now();
        if (now > new Date(session.expiresAt).getTime()) return null;
        if (now - new Date(session.lastSeenAt).getTime() > sessionIdleTtlSeconds * 1000) return null;
        const user = t.users[session.userId];
        if (!user || user.status !== 'active') return null;
        if (user.activeSessionId !== sessionId) return null;
        // P2.6: the user's live key must still be claimed and unexpired.
        const live = Object.values(t.keys).filter(k => k.userId === user.userId && (k.status === 'unused' || k.status === 'claimed'));
        if (live.length !== 1 || live[0].status !== 'claimed') return null;
        if (live[0].expiresAt && now > new Date(live[0].expiresAt).getTime()) return null;
        return { ...session };
      });
    },

    async touchSession(sessionId) {
      return mutate(async (t) => {
        const session = t.sessions[sessionId];
        if (session) session.lastSeenAt = new Date().toISOString();
      });
    },

    async revokeSession(sessionId) {
      return mutate(async (t) => {
        const session = t.sessions[sessionId];
        if (!session) return { ok: false };
        session.status = 'revoked';
        const user = t.users[session.userId];
        if (user && user.activeSessionId === sessionId) user.activeSessionId = null;
        return { ok: true };
      });
    },

    async revokeKey(keyId) {
      return mutate(async (t) => {
        const key = t.keys[keyId];
        if (!key) return { ok: false };
        key.status = 'revoked';
        const user = t.users[key.userId];
        if (user) revokeUserActiveSession(t, user);
        return { ok: true };
      });
    },

    async resetDevice(userId) {
      return mutate(async (t) => {
        const user = t.users[userId];
        if (!user) return { ok: false };
        revokeUserActiveSession(t, user);
        for (const [id, device] of Object.entries(t.devices)) {
          if (device.userId === userId) delete t.devices[id];
        }
        // Allow exactly one new claim: a currently-claimed key returns to
        // "unused" so the next authenticate() is treated as a fresh claim.
        for (const key of Object.values(t.keys)) {
          if (key.userId === userId && key.status === 'claimed') {
            key.status = 'unused';
            key.claimedAt = null;
          }
        }
        return { ok: true };
      });
    },

    // P2.4-C M-06, same policy as the AccessUser Durable Object: the newest
    // key's absolute deadline is inherited exactly (unlimited stays unlimited,
    // and the store's default TTL is not re-applied as a fresh window); a past
    // deadline refuses the replacement; an explicit ttlSeconds can only
    // shorten it. P2.4-C-FINAL F01: compare-and-swap on keyVersion, like the
    // object — of concurrent replacements with the same expectedKeyVersion
    // exactly one wins. Version check, deadline check and write all happen
    // under the same Mutex.
    async replaceKey(userId, { ttlSeconds, expectedKeyVersion } = {}) {
      return mutate(async (t) => {
        if (!Number.isInteger(expectedKeyVersion)) return { ok: false, reason: 'version_required' };
        const user = t.users[userId];
        if (!user) return { ok: false };
        const currentVersion = keyVersionOf(t, user);
        if (currentVersion !== expectedKeyVersion) return { ok: false, reason: 'version_conflict' };
        const userKeys = Object.values(t.keys).filter(k => k.userId === userId);
        const previous = userKeys[userKeys.length - 1];
        const inherited = previous?.expiresAt ?? null;
        const now = Date.now();
        if (inherited !== null && now >= new Date(inherited).getTime()) return { ok: false, reason: 'key_expired' };
        const requested = ttlSeconds === undefined || ttlSeconds === null ? null : new Date(now + ttlSeconds * 1000).toISOString();
        const expiresAt = inherited === null
          ? requested
          : (requested === null || new Date(inherited).getTime() <= new Date(requested).getTime() ? inherited : requested);
        for (const key of userKeys) {
          if (key.status !== 'revoked') key.status = 'revoked';
        }
        revokeUserActiveSession(t, user);
        const { rawKey, keyRecord } = await mintKey(t, userId, null, { expiresAt });
        user.keyVersion = currentVersion + 1;
        user.updatedAt = new Date().toISOString();
        return { ok: true, rawKey, key: keyRecord };
      });
    },

    async setUserStatus(userId, status) {
      return mutate(async (t) => {
        const user = t.users[userId];
        if (!user) return { ok: false };
        user.status = status;
        user.updatedAt = new Date().toISOString();
        if (status === 'disabled') revokeUserActiveSession(t, user);
        return { ok: true, user: { ...user } };
      });
    },

    // Diagnostics only (used by tests to assert no plaintext key leaks).
    async snapshot() {
      return read((t) => structuredClone(t));
    },
  };
}
