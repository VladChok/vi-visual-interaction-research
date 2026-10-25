// The session verification boundary the gate trusts, and the one place in
// ua/identity that reaches into worker/.
//
// Production: accessSessionVerifier(env) wraps the existing Private Access v2
// adapter, createDurableObjectStore(env) (worker/v2/doStore.mjs). It checks
// the token's HMAC routing tag under ROUTING_SECRET before contacting any
// object, and the user's AccessUser Durable Object then checks digest,
// session status, user status, current-session, idle and absolute TTL in one
// storage transaction. No new session logic lives here.
//
// Tests may hand the gate any object with validateSession(token). The gate
// reports which kind it holds (gate.sessionBoundary), so a test double can
// never be mistaken for the production boundary.

import { createDurableObjectStore } from '../../worker/v2/doStore.mjs';

// Same cookie as worker/v2/gateway.mjs SESSION_COOKIE.
export const SESSION_COOKIE = '__Host-vi2_session';
export const PRODUCTION_BOUNDARY = 'access-v2-durable-object';
export const INJECTED_BOUNDARY = 'injected-test-double';

const TOKEN_CHARS = /^[A-Za-z0-9._-]{1,256}$/;
const production = new WeakSet();

export function accessSessionVerifier(env) {
  const store = createDurableObjectStore(env);
  const verifier = Object.freeze({
    validateSession: (token) => store.validateSession(token),
  });
  production.add(verifier);
  return verifier;
}

export function boundaryOf(verifier) {
  return production.has(verifier) ? PRODUCTION_BOUNDARY : INJECTED_BOUNDARY;
}

// The session token from the request's Cookie header, or null. Exactly one
// cookie of that name, and a value with no escapes; anything else is no
// session. The value is not decoded and not otherwise interpreted here.
export function readSessionToken(cookieHeader) {
  if (typeof cookieHeader !== 'string' || cookieHeader.length === 0) return { token: null, problem: 'no_session' };
  let token = null;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() !== SESSION_COOKIE) continue;
    if (token !== null) return { token: null, problem: 'session_invalid' };
    token = part.slice(idx + 1).trim();
  }
  if (token === null) return { token: null, problem: 'no_session' };
  if (!TOKEN_CHARS.test(token)) return { token: null, problem: 'session_invalid' };
  return { token, problem: null };
}
