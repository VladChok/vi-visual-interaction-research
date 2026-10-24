// Admin request authentication — the adapter boundary between the Admin
// Worker and whatever proves "this is the OWNER's Manager". The mode is
// chosen explicitly by ADMIN_AUTH_MODE; an unset or unknown mode throws, and
// the Admin Worker turns that into a 503 (fail closed).
//
//   dev-token          LOCAL ONLY. Bearer token (ADMIN_DEV_TOKEN, a secret of
//                      >= 32 chars) compared in constant time, and only for
//                      loopback hosts and non-browser requests (no Origin).
//                      Loopback is a second fence, not the authentication.
//                      Refused outright — fail closed at construction, before
//                      any request is seen — when ADMIN_ENV is explicitly
//                      "production": the per-request loopback/Origin check is
//                      defense in depth, not the thing that decides whether
//                      dev-token is allowed to exist in this configuration.
//   cloudflare-access  PRODUCTION BOUNDARY (P2.4-B2). An Access application in
//                      front of this Worker with a Service Auth policy: the
//                      Manager authenticates to Cloudflare's edge with a
//                      service token (CF-Access-Client-Id/-Secret, sent by
//                      manager/remoteStore.mjs), and the edge — only once that
//                      token checks out — attaches a signed Cf-Access-Jwt-
//                      Assertion header before the request ever reaches this
//                      Worker. This module verifies that JWT's signature
//                      against the team's published JWKS (rotation-aware,
//                      cached, never fetched from an unverified location),
//                      its iss/aud/exp/nbf/iat, restricts the algorithm to
//                      RS256 only, and finally confirms the token is the
//                      configured service token specifically — so a
//                      signed-but-ordinary Cloudflare Access *user* JWT, even
//                      with the right audience, is still rejected.
//
// Service Auth JWT profile (P2.4-C H-02/L-05), per Cloudflare's documented
// service-token example — "type": "app", "aud", "exp", "iss", "iat",
// "common_name": "<Client ID>", "sub": "" (an empty string "when
// authentication was through a service token"). A user JWT instead carries a
// non-empty `sub` (the user id) and `email`. Accepted only if ALL hold:
// iss/aud/exp/iat/sub/common_name present; type === "app"; common_name ===
// the configured Client ID; sub === "" exactly; no `email`.
//
// JWKS (P2.4-C M-05): one remote JWKS resolver per trusted JWKS URL, reused
// across requests in an isolate, so jose's key cache, refetch cooldown and
// rotation handling actually work instead of starting cold on every request.
import { createRemoteJWKSet, customFetch, jwtVerify } from 'jose';
import { sha256Hex } from '../auth.mjs';
import { constantTimeEqual } from '../v2/do/keyFormat.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
const BEARER_RE = /^Bearer ([A-Za-z0-9_-]{32,256})$/;
const MIN_DEV_TOKEN_LENGTH = 32;

const TEAM_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/i;
const AUD_RE = /^[0-9a-f]{64}$/i;
const CLIENT_ID_RE = /^[A-Za-z0-9-]{8,100}\.access$/;
const JWT_HEADER = 'cf-access-jwt-assertion';
const CLOCK_TOLERANCE_SECONDS = 60;
// Must be present (jose enforces presence; values are checked below).
const REQUIRED_CLAIMS = ['iss', 'aud', 'exp', 'iat', 'sub', 'common_name'];
const MAX_CACHED_JWKS = 8;

// Production resolvers, keyed by the trusted JWKS URL and its timing options.
// Test resolvers (an injected fetch) live apart, per overrides object, so a
// test stub can never be served to production and tests stay isolated.
const sharedJwks = new Map();
const overrideJwks = new WeakMap();

export function getJwksResolver(jwksUrl, overrides = {}) {
  const options = {
    cacheMaxAge: overrides.cacheMaxAge ?? 10 * 60 * 1000,
    cooldownDuration: overrides.cooldownDuration ?? 30 * 1000,
    timeoutDuration: overrides.timeoutDuration ?? 5000,
  };
  const key = `${jwksUrl.href}|${options.cacheMaxAge}|${options.cooldownDuration}|${options.timeoutDuration}`;
  const hasOverrides = Object.keys(overrides).length > 0;
  let store = sharedJwks;
  if (hasOverrides) {
    store = overrideJwks.get(overrides) ?? new Map();
    overrideJwks.set(overrides, store);
  }
  let resolver = store.get(key);
  if (!resolver) {
    if (store.size >= MAX_CACHED_JWKS) store.clear(); // bounded; only trusted config ever lands here
    resolver = createRemoteJWKSet(jwksUrl, {
      ...options,
      ...(overrides.fetchImpl ? { [customFetch]: overrides.fetchImpl } : {}),
    });
    store.set(key, resolver);
  }
  return resolver;
}

export function createAdminAuthenticator(env, overrides = {}) {
  const mode = env?.ADMIN_AUTH_MODE;
  if (mode === 'dev-token') {
    // A production configuration must never carry the weaker dev-token
    // mode at all — this is an explicit, trusted config flag, not the
    // per-request Host-header check below, which is only a second fence.
    if (env?.ADMIN_ENV === 'production') throw new Error('admin_auth_unconfigured');
    return devTokenAuthenticator(env);
  }
  if (mode === 'cloudflare-access') return cloudflareAccessAuthenticator(env, overrides);
  throw new Error('admin_auth_unconfigured');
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

// overrides lets tests inject a fetch stub and shrink the JWKS refetch
// cooldown; production callers (createAdminAuthenticator(env) with no second
// argument) always get the real fetch and the real timing.
function cloudflareAccessAuthenticator(env, overrides = {}) {
  const teamDomain = env.ADMIN_ACCESS_TEAM_DOMAIN;
  const aud = env.ADMIN_ACCESS_AUD;
  const serviceClientId = env.ADMIN_ACCESS_SERVICE_CLIENT_ID;
  if (typeof teamDomain !== 'string' || !TEAM_DOMAIN_RE.test(teamDomain)) throw new Error('admin_auth_unconfigured');
  if (typeof aud !== 'string' || !AUD_RE.test(aud)) throw new Error('admin_auth_unconfigured');
  if (typeof serviceClientId !== 'string' || !CLIENT_ID_RE.test(serviceClientId)) throw new Error('admin_auth_unconfigured');

  // The issuer and the JWKS URL are both built only from this trusted,
  // operator-supplied team domain — never from the request, the JWT header,
  // or any other attacker-reachable value. That is what rules out SSRF via a
  // forged `iss`: there is nothing in the verification path that reads an
  // issuer or URL out of the token being verified.
  const issuer = `https://${teamDomain}`;
  const jwksUrl = new URL('/cdn-cgi/access/certs', issuer);
  const JWKS = getJwksResolver(jwksUrl, overrides);

  return {
    mode: 'cloudflare-access',
    async authenticate(request) {
      // Only this header is ever consulted — never a query string, never a
      // cookie. Its mere presence proves nothing by itself; everything below
      // must also hold.
      const assertion = request.headers.get(JWT_HEADER);
      if (!assertion) return false;
      try {
        const { payload, protectedHeader } = await jwtVerify(assertion, JWKS, {
          issuer,
          audience: aud,
          algorithms: ['RS256'], // never "none", never HS256 — ruled out before a key is even resolved
          clockTolerance: CLOCK_TOLERANCE_SECONDS,
          requiredClaims: REQUIRED_CLAIMS, // L-05: no token without exp (or any other profile claim)
        });
        if (protectedHeader.alg !== 'RS256') return false; // belt-and-suspenders alongside the option above
        if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) return false;
        if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) return false;
        if (payload.iat > Date.now() / 1000 + CLOCK_TOLERANCE_SECONDS) return false; // not issued in the future
        // Service Auth identity (H-02): this Worker exists only for the
        // Manager's service token, never for an interactively-authenticated
        // end user. common_name names the service token's Client ID; a
        // service-token JWT's sub is documented as an empty string, while a
        // user JWT carries the user's id there and an email.
        if (payload.type !== 'app') return false;
        if (payload.common_name !== serviceClientId) return false;
        if (payload.sub !== '') return false;
        if ('email' in payload) return false;
        return true;
      } catch {
        // Every failure — bad signature, wrong iss/aud, expired, not-yet-
        // valid, unknown kid, JWKS unreachable, malformed token — collapses
        // to the same `false` here. Nothing about which check failed, or
        // about the token's own content, ever escapes this function.
        return false;
      }
    },
  };
}
