// UA-2b PermissionStore — pure logic shared by the Durable Object, the
// Permission Worker and Node tests. No storage, no Cloudflare APIs; crypto
// is WebCrypto (globalThis.crypto.subtle), present in workerd and Node.
//
// Policy validation is UA-1's compilePolicy(), unchanged. Nothing here
// decides access: the permissionVersion rule below only compares two
// documents, and the write envelope only proves who asked for a write.

import { compilePolicy } from '../authz/index.mjs';

// ---- limits (UA-2b DESIGN R1; local prototype values) ---------------------

export const MAX_DOCUMENT_BYTES = 256 * 1024; // D3
export const RETAINED_VERSIONS = 50; // D4: head included
export const MIN_RETAINED_VERSIONS = 10;
export const CHANGE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000; // D4
export const MAX_CHANGE_ROWS = 10_000; // hard bound on the change log
export const MAX_ENVELOPE_LIFETIME_MS = 300_000; // D14: 5 minutes
export const CLOCK_SKEW_MS = 60_000; // D14
export const MAX_LIST_LIMIT = 50;
export const MAX_WRITE_KEYS = 2;
export const MIN_KEY_BYTES = 32;
const MAX_DEPTH = 64;

export const ENVELOPE_FORMAT = 'ua.pstore.envelope/1';
export const OPERATION_REPLACE = 'policy.replace';

// Every reason a replace() may return. A fault is never one of them: faults
// throw the single generic UNAVAILABLE.
export const REFUSALS = Object.freeze({
  VERSION_CONFLICT: 'version_conflict',
  VERSION_NOT_NEXT: 'version_not_next',
  INVALID_POLICY: 'invalid_policy',
  DOCUMENT_TOO_LARGE: 'document_too_large',
  IDEMPOTENCY_CONFLICT: 'idempotency_conflict',
  ENVELOPE_INVALID: 'envelope_invalid',
});
export const UNAVAILABLE = 'permissions_unavailable';

// ---- canonical JSON and digests ------------------------------------------

const OBJECT_PROTO = Object.getPrototypeOf({});

// Keys sorted recursively, no whitespace. Only JSON data is accepted: a
// Map, Date, undefined, function, symbol, NaN or Infinity anywhere throws.
export function canonicalJson(value) {
  return encode(value, 0);
}

function encode(value, depth) {
  if (depth > MAX_DEPTH) throw new TypeError('not_canonical');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('not_canonical');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((v) => encode(v, depth + 1)).join(',')}]`;
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== OBJECT_PROTO && proto !== null) throw new TypeError('not_canonical');
    const keys = Object.keys(value).sort();
    if (Reflect.ownKeys(value).length !== keys.length) throw new TypeError('not_canonical');
    return `{${keys.map((k) => `${JSON.stringify(k)}:${encode(value[k], depth + 1)}`).join(',')}}`;
  }
  throw new TypeError('not_canonical');
}

const utf8 = new TextEncoder();

export function byteLength(text) {
  return utf8.encode(text).length;
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', utf8.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ---- document validation (outside storage) -------------------------------

// → { canonical, refusal }. canonical is null only when the value is not
// JSON data at all; refusal is null when the document may be written.
// Order: canonical JSON, byte cap, then UA-1 compilePolicy() on the parsed
// canonical text, so what is checked is exactly what would be stored.
export function validateDocument(document) {
  let canonical;
  try {
    canonical = canonicalJson(document);
  } catch {
    return { canonical: null, refusal: REFUSALS.INVALID_POLICY };
  }
  if (byteLength(canonical) > MAX_DOCUMENT_BYTES) return { canonical, refusal: REFUSALS.DOCUMENT_TOO_LARGE };
  const compiled = compilePolicy(JSON.parse(canonical));
  return { canonical, refusal: compiled.ok ? null : REFUSALS.INVALID_POLICY };
}

// ---- permissionVersion rule (D6) ------------------------------------------
// A principal's permissionVersion may never fall below the highest value the
// store ever accepted for it (kept even after the principal is removed), and
// it must rise above that value whenever the principal's effective
// permissions change. Effective permissions = for each of its grants: the
// application, whether it is enabled, the resource and the role's actions
// with their resource types. A renamed grantId alone is not a change.
// Both documents must already have passed compilePolicy().

export function permissionSurfaces(document) {
  const out = new Map();
  for (const id of Object.keys(document.principals)) out.set(id, new Set());
  for (const g of document.grants) {
    const app = Object.hasOwn(document.applications, g.applicationId) ? document.applications[g.applicationId] : null;
    const entry = app === null
      // Built-in application (UA itself): the role names its fixed capability.
      ? { app: g.applicationId, builtinRole: g.role, resource: g.resourceId }
      : {
        app: g.applicationId,
        enabled: app.enabled === true,
        resource: g.resourceId,
        actions: (Object.hasOwn(app.roles, g.role) ? app.roles[g.role] : [])
          .map((a) => [a, Object.hasOwn(app.actions, a) ? app.actions[a].resourceType : null])
          .sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0)),
      };
    out.get(g.principalId)?.add(canonicalJson(entry));
  }
  return new Map([...out].map(([id, set]) => [id, [...set].sort().join('\n')]));
}

// → problems (empty = allowed). highWater: Map(principalId → highest
// permissionVersion ever accepted). previous: the head document or null.
export function permissionVersionProblems(previous, next, highWater) {
  const before = previous === null ? new Map() : permissionSurfaces(previous);
  const problems = [];
  for (const [id, surface] of permissionSurfaces(next)) {
    const version = next.principals[id].permissionVersion;
    const high = highWater.get(id);
    if (high === undefined) continue; // never seen: any starting value
    if (version < high) problems.push(`permission_version_decreased:${id}`);
    else if (before.get(id) !== surface && version === high) problems.push(`permission_version_not_raised:${id}`);
  }
  return problems.sort();
}

// ---- write envelope (R1 section 6a) -----------------------------------------

const ENVELOPE_KEYS = Object.freeze([
  'actor', 'changeId', 'expectedPolicyVersion', 'expiresAt', 'format', 'issuedAt',
  'keyVersion', 'mac', 'nextDigest', 'nextPolicyVersion', 'operation', 'store',
]);
const STORE_ID = /^[a-z0-9-]{1,32}\/[a-z0-9-]{1,32}\/[a-z]{1,16}$/;
const CHANGE_ID = /^[A-Za-z0-9_-]{16,64}$/;
const ACTOR = /^[a-z][a-z0-9-]{1,31}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const MAC = /^[A-Za-z0-9_-]{43}$/;
const KEY_VERSION = /^[1-9][0-9]{0,8}$/;
const isCount = (v) => Number.isSafeInteger(v) && v >= 0;

export const isStoreId = (v) => typeof v === 'string' && STORE_ID.test(v);
export const isActor = (v) => typeof v === 'string' && ACTOR.test(v);

// Exact key set, own data properties, every grammar. → envelope copy or null.
export function parseEnvelope(raw) {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const proto = Object.getPrototypeOf(raw);
  if (proto !== OBJECT_PROTO && proto !== null) return null;
  const own = Reflect.ownKeys(raw);
  if (own.length !== ENVELOPE_KEYS.length) return null;
  const e = Object.create(null);
  for (const key of own) {
    if (typeof key !== 'string' || !ENVELOPE_KEYS.includes(key)) return null;
    const desc = Reflect.getOwnPropertyDescriptor(raw, key);
    if (!('value' in desc) || !desc.enumerable) return null;
    e[key] = desc.value;
  }
  const ok = e.format === ENVELOPE_FORMAT
    && e.operation === OPERATION_REPLACE
    && isStoreId(e.store)
    && isCount(e.expectedPolicyVersion)
    && Number.isSafeInteger(e.nextPolicyVersion) && e.nextPolicyVersion === e.expectedPolicyVersion + 1
    && typeof e.nextDigest === 'string' && HEX64.test(e.nextDigest)
    && typeof e.changeId === 'string' && CHANGE_ID.test(e.changeId)
    && isActor(e.actor)
    && isCount(e.issuedAt) && isCount(e.expiresAt)
    && e.issuedAt < e.expiresAt && e.expiresAt <= e.issuedAt + MAX_ENVELOPE_LIFETIME_MS
    && Number.isSafeInteger(e.keyVersion) && e.keyVersion >= 1 && KEY_VERSION.test(String(e.keyVersion))
    && typeof e.mac === 'string' && MAC.test(e.mac);
  return ok ? Object.freeze(e) : null;
}

// The exact bytes the MAC covers: 11 lines, '\n'-joined, no trailing newline.
// No field grammar allows '\n' or '=' in a value, so lines cannot be shifted.
export function signingInput(e) {
  return [
    ENVELOPE_FORMAT,
    `operation=${e.operation}`,
    `store=${e.store}`,
    `expected=${e.expectedPolicyVersion}`,
    `next=${e.nextPolicyVersion}`,
    `digest=${e.nextDigest}`,
    `change=${e.changeId}`,
    `actor=${e.actor}`,
    `iat=${e.issuedAt}`,
    `exp=${e.expiresAt}`,
    `kv=${e.keyVersion}`,
  ].join('\n');
}

// What makes two requests "the same" for idempotency (R1 6b): the signed
// request lines without issuedAt, expiresAt and keyVersion, so a re-signed
// retry (new expiry, rotated key) is still the same request.
export function fingerprintInput(e) {
  return [
    `operation=${e.operation}`,
    `store=${e.store}`,
    `expected=${e.expectedPolicyVersion}`,
    `next=${e.nextPolicyVersion}`,
    `digest=${e.nextDigest}`,
    `actor=${e.actor}`,
  ].join('\n');
}

export function base64urlDecode(text) {
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

// POLICY_WRITE_KEYS: JSON { "<keyVersion>": "<base64url key>" }, 1–2 entries,
// each key at least 32 bytes. → Map(keyVersion → raw bytes) or null.
export function parseWriteKeys(json) {
  if (typeof json !== 'string' || json.length === 0 || json.length > 1024) return null;
  let map;
  try {
    map = JSON.parse(json);
  } catch {
    return null;
  }
  if (typeof map !== 'object' || map === null || Array.isArray(map)) return null;
  const entries = Object.entries(map);
  if (entries.length < 1 || entries.length > MAX_WRITE_KEYS) return null;
  const out = new Map();
  for (const [version, key] of entries) {
    if (!KEY_VERSION.test(version) || typeof key !== 'string' || !/^[A-Za-z0-9_-]+$/.test(key)) return null;
    let bytes;
    try {
      bytes = base64urlDecode(key);
    } catch {
      return null;
    }
    if (bytes.length < MIN_KEY_BYTES) return null;
    out.set(Number(version), bytes);
  }
  return out;
}

// The envelope check, before any storage access. Every failure is the same
// `false`: the caller learns only "envelope_invalid".
//   ctx: { document digest, expectedPolicyVersion argument, policyVersion of
//          the document, storeId, actors (Set), keys (Map), now }
export async function verifyEnvelope(envelope, ctx) {
  if (envelope === null) return false;
  if (envelope.store !== ctx.storeId || !ctx.actors.has(envelope.actor)) return false;
  if (envelope.expectedPolicyVersion !== ctx.expectedPolicyVersion) return false;
  if (envelope.nextPolicyVersion !== ctx.documentPolicyVersion) return false;
  if (envelope.nextDigest !== ctx.digest) return false;
  const raw = ctx.keys.get(envelope.keyVersion);
  if (raw === undefined) return false;
  if (!isFresh(envelope, ctx.now)) return false;
  const key = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  return crypto.subtle.verify('HMAC', key, base64urlDecode(envelope.mac), utf8.encode(signingInput(envelope)));
}

// The clock must be within [issuedAt − skew, expiresAt].
export function isFresh(envelope, now) {
  return now >= envelope.issuedAt - CLOCK_SKEW_MS && now <= envelope.expiresAt;
}
