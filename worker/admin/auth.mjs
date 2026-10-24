// Admin request authentication — the adapter boundary between the Admin
// Worker and whatever proves "this is the OWNER's Manager". The mode is
// chosen explicitly by ADMIN_AUTH_MODE; an unset or unknown mode throws, and
// the Admin Worker turns that into a 503 (fail closed).
//
//   dev-token          LOCAL ONLY. Bearer token (ADMIN_DEV_TOKEN, a secret of
//                      >= 32 chars) compared in constant time, and only for
//                      loopback hosts and non-browser requests (no Origin).
//                      Loopback is a second fence, not the authentication.
//   cloudflare-access  PRODUCTION BOUNDARY, not implemented in P2.3. Intended:
//                      Access application with a Service Auth policy and a
//                      service token; the Worker verifies Cf-Access-Jwt-Assertion
//                      (signature against the team's certs, `aud`, `iss`, expiry)
//                      plus an HMAC request signature with timestamp + nonce.
//                      Until built and reviewed it denies every request.
import { sha256Hex } from '../auth.mjs';
import { constantTimeEqual } from '../v2/do/keyFormat.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
const BEARER_RE = /^Bearer ([A-Za-z0-9_-]{32,256})$/;
const MIN_DEV_TOKEN_LENGTH = 32;

export function createAdminAuthenticator(env) {
  switch (env?.ADMIN_AUTH_MODE) {
    case 'dev-token':
      return devTokenAuthenticator(env);
    case 'cloudflare-access':
      return cloudflareAccessAuthenticator();
    default:
      throw new Error('admin_auth_unconfigured');
  }
}

function devTokenAuthenticator(env) {
  const expected = env.ADMIN_DEV_TOKEN;
  if (typeof expected !== 'string' || expected.length < MIN_DEV_TOKEN_LENGTH) throw new Error('admin_auth_unconfigured');
  return {
    mode: 'dev-token',
    async authenticate(request) {
      if (!LOOPBACK_HOSTS.has(new URL(request.url).hostname)) return false;
      if (request.headers.has('origin')) return false; // never from a browser page
      const match = BEARER_RE.exec(request.headers.get('authorization') || '');
      if (!match) return false;
      // Hash both sides so the comparison is constant-time regardless of length.
      return constantTimeEqual(await sha256Hex(match[1]), await sha256Hex(expected));
    },
  };
}

function cloudflareAccessAuthenticator() {
  return {
    mode: 'cloudflare-access',
    async authenticate() {
      return false;
    },
  };
}
