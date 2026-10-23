export const SESSION_COOKIE = 'vi_session';

export function parseCookie(header, name = SESSION_COOKIE) {
  if (!header) return null;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return null;
}

// Secure/HttpOnly/SameSite=Strict/Path=/ per the accepted design — no
// exceptions for local dev; loopback addresses are treated as a secure
// context by current browsers, so Secure cookies still work over local http.
export function sessionCookieHeader(token, ttlSeconds, name = SESSION_COOKIE) {
  return `${name}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${ttlSeconds}`;
}

export function clearedSessionCookieHeader(name = SESSION_COOKIE) {
  return `${name}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}
