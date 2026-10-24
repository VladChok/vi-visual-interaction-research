// Wire formats for VI Access v0.2 tokens on Cloudflare Durable Objects.
//
//   access key:     vi2.<userId>.<tag>.<secret>
//   session token: vi2s.<userId>.<tag>.<secret>
//
// userId (16 random bytes) names the user's Durable Object and is NOT a
// secret. tag = first 16 bytes of HMAC-SHA-256(ROUTING_SECRET, "vi2:" + userId)
// lets the Worker reject invented userIds before touching any object; it
// proves nothing about the holder. Only <secret> (32 random bytes) grants
// access, and it is checked inside the object against a stored SHA-256 digest.
// Device tokens are a bare random secret, checked inside the user's object.
//
// Portable Web Crypto only — runs under workerd and Node alike.
import { randomToken } from '../../auth.mjs';

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const KEY_RE = /^vi2\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/;
const SESSION_RE = /^vi2s\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/;
const DEVICE_RE = /^[A-Za-z0-9_-]{43}$/;
const USER_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const MIN_ROUTING_SECRET_LENGTH = 32;

function toBase64Url(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i], b1 = bytes[i + 1], b2 = bytes[i + 2];
    const triplet = (b0 << 16) | ((b1 ?? 0) << 8) | (b2 ?? 0);
    out += B64URL[(triplet >> 18) & 63];
    out += B64URL[(triplet >> 12) & 63];
    out += b1 === undefined ? '' : B64URL[(triplet >> 6) & 63];
    out += b2 === undefined ? '' : B64URL[triplet & 63];
  }
  return out;
}

export function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function isUserId(value) {
  return typeof value === 'string' && USER_ID_RE.test(value);
}

export function newUserId() {
  return randomToken(16);
}

export function newSecret() {
  return randomToken(32);
}

export async function routingTag(routingSecret, userId) {
  if (typeof routingSecret !== 'string' || routingSecret.length < MIN_ROUTING_SECRET_LENGTH) {
    throw new Error('routing_secret_missing');
  }
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(routingSecret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode('vi2:' + userId));
  return toBase64Url(new Uint8Array(mac).slice(0, 16));
}

export async function hasValidTag(routingSecret, userId, tag) {
  return constantTimeEqual(await routingTag(routingSecret, userId), tag);
}

export function formatKey(userId, tag, secret) {
  return `vi2.${userId}.${tag}.${secret}`;
}

export function formatSessionToken(userId, tag, secret) {
  return `vi2s.${userId}.${tag}.${secret}`;
}

function parseWith(re, value) {
  if (typeof value !== 'string') return null;
  const match = re.exec(value);
  return match ? { userId: match[1], tag: match[2], secret: match[3] } : null;
}

export function parseKey(value) {
  return parseWith(KEY_RE, value);
}

export function parseSessionToken(value) {
  return parseWith(SESSION_RE, value);
}

export function isDeviceToken(value) {
  return typeof value === 'string' && DEVICE_RE.test(value);
}
