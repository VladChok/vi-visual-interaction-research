// Portable auth helpers: standard Web Crypto / fetch APIs only, so this module
// runs unchanged under Cloudflare Workers and under local Node (>=18) dev/test.

const BASE64URL_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const KEY_PREFIX = 'key:';
const SESSION_PREFIX = 'session:';

function toBase64Url(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i], b1 = bytes[i + 1], b2 = bytes[i + 2];
    const triplet = (b0 << 16) | ((b1 ?? 0) << 8) | (b2 ?? 0);
    out += BASE64URL_CHARS[(triplet >> 18) & 63];
    out += BASE64URL_CHARS[(triplet >> 12) & 63];
    out += b1 === undefined ? '' : BASE64URL_CHARS[(triplet >> 6) & 63];
    out += b2 === undefined ? '' : BASE64URL_CHARS[triplet & 63];
  }
  return out;
}

// High-entropy random token (default 32 bytes = 256 bits). Used both for
// session tokens and for generated raw access keys.
export function randomToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

export async function sha256Hex(value) {
  const data = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// The raw key is never stored — only its hash. Keys are high-entropy and
// server-generated, so a plain SHA-256 lookup hash is sufficient (no need for
// slow password hashing, which exists to compensate for low-entropy secrets).
export async function validateKey(env, rawKey) {
  if (!rawKey) return null;
  const hash = await sha256Hex(rawKey);
  const raw = await env.ACCESS_KV.get(KEY_PREFIX + hash);
  if (!raw) return null;
  let record;
  try { record = JSON.parse(raw); } catch { return null; }
  if (record.status !== 'active') return null;
  if (record.expiresAt && Date.now() > new Date(record.expiresAt).getTime()) return null;
  return { hash, ...record };
}

export function keyRecordKey(hash) {
  return KEY_PREFIX + hash;
}

export async function createSession(env, keyHash, ttlSeconds) {
  const token = randomToken(32);
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
  await env.ACCESS_KV.put(
    SESSION_PREFIX + token,
    JSON.stringify({ keyHash, createdAt: new Date().toISOString(), expiresAt }),
    { expirationTtl: ttlSeconds },
  );
  return { token, ttlSeconds };
}

export async function validateSession(env, token) {
  if (!token) return null;
  const raw = await env.ACCESS_KV.get(SESSION_PREFIX + token);
  if (!raw) return null;
  let record;
  try { record = JSON.parse(raw); } catch { return null; }
  if (Date.now() > new Date(record.expiresAt).getTime()) return null;
  return record;
}

export async function deleteSession(env, token) {
  if (token) await env.ACCESS_KV.delete(SESSION_PREFIX + token);
}
