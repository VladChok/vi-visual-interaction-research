// Distinct cookie names from v0.1 (vi_session) so both gates can coexist
// during the parallel dev-verification period described in the v0.2
// migration plan without colliding on the same origin.
export const SESSION_COOKIE = 'vi2_session';
export const DEVICE_COOKIE = 'vi2_device';

export function parseCookie(header, name) {
  if (!header) return null;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return null;
}

export function sessionCookieHeader(token, ttlSeconds) {
  return `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${ttlSeconds}`;
}

export function clearedSessionCookieHeader() {
  return `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

// The device cookie identifies "this browser" independently of any one
// session, and deliberately outlives a session/logout so a repeat login is
// recognised as the same device. Still purely an opaque random value — no
// IP, no fingerprinting, no hardware id, per the accepted design.
const DEVICE_MAX_AGE_SECONDS = 60 * 60 * 24 * 365; // 1 year, dev default

export function deviceCookieHeader(deviceId) {
  return `${DEVICE_COOKIE}=${deviceId}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${DEVICE_MAX_AGE_SECONDS}`;
}
