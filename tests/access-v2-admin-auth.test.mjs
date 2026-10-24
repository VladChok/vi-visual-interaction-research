// P2.4-B2 — the Admin Worker's production authenticator: Cloudflare Access
// Service Auth, verified end to end against a locally-generated RSA key pair
// and a fake JWKS endpoint (never the real Cloudflare network). Every test
// here is local: no real Cloudflare credentials, no real Cloudflare JWT, no
// network call that could reach the real internet.
//
// createAdminAuthenticator(env, overrides) and handleAdminRequest(request,
// env, authenticatorOverrides) both accept an injectable `fetchImpl` (and,
// for the JWKS resolver, a short cooldown/cache) purely for these tests —
// production callers (worker/admin/entry.mjs) never pass that third
// argument, so the real deployment always uses the real fetch and timing.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as jose from 'jose';
import { createAdminAuthenticator, getJwksResolver } from '../worker/admin/auth.mjs';
import { handleAdminRequest } from '../worker/admin/handler.mjs';

const TEAM_DOMAIN = 'test-team.cloudflareaccess.com';
const ISSUER = `https://${TEAM_DOMAIN}`;
const JWKS_URL = `${ISSUER}/cdn-cgi/access/certs`;
const AUD = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';
const SERVICE_CLIENT_ID = '0123456789abcdef0123456789abcdef.access';
const OTHER_CLIENT_ID = 'fedcba9876543210fedcba9876543210.access';
const JWT_HEADER = 'cf-access-jwt-assertion';

function accessEnv(overrides = {}) {
  return {
    ADMIN_AUTH_MODE: 'cloudflare-access',
    ADMIN_ACCESS_TEAM_DOMAIN: TEAM_DOMAIN,
    ADMIN_ACCESS_AUD: AUD,
    ADMIN_ACCESS_SERVICE_CLIENT_ID: SERVICE_CLIENT_ID,
    ...overrides,
  };
}

async function makeKey() {
  const { publicKey, privateKey } = await jose.generateKeyPair('RS256', { extractable: true });
  const jwk = await jose.exportJWK(publicKey);
  const kid = await jose.calculateJwkThumbprint(jwk);
  return { privateKey, publicKey, kid, jwk: { ...jwk, kid, alg: 'RS256', use: 'sig' } };
}

// A fetchImpl matching jose's FetchImplementation contract: returns whatever
// JWKS the test currently has `keysRef` pointing at, so a test can "rotate"
// keys mid-run by reassigning `keysRef.current`. Records every URL it was
// called with, so a test can assert the JWKS was only ever fetched from the
// trusted, team-domain-derived address.
function jwksFetch(keysRef, calledUrls = []) {
  return async (url) => {
    calledUrls.push(String(url));
    return new Response(JSON.stringify({ keys: keysRef.current }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
}

function failingFetch(status = 503) {
  return async () => new Response('jwks unavailable', { status });
}

async function signJwt({
  privateKey, kid, alg = 'RS256', claims = {},
  issuer = ISSUER, audience = AUD, iat, exp, nbf,
}) {
  const now = Math.floor(Date.now() / 1000);
  let jwt = new jose.SignJWT(claims).setProtectedHeader({ alg, kid });
  if (issuer !== null) jwt = jwt.setIssuer(issuer);
  if (audience !== null) jwt = jwt.setAudience(audience);
  if (iat !== null) jwt = jwt.setIssuedAt(iat ?? now); // null = omit the claim
  if (exp !== null) jwt = jwt.setExpirationTime(exp ?? now + 300);
  if (nbf !== undefined) jwt = jwt.setNotBefore(nbf);
  return jwt.sign(privateKey);
}

// Cloudflare's documented Service Auth JWT (P2.4-C H-02): type "app",
// common_name = the service token's Client ID, sub = "" (empty for a service
// token). iss/aud/iat/exp are set by signJwt below.
function serviceClaims(clientId = SERVICE_CLIENT_ID) {
  return { type: 'app', common_name: clientId, sub: '' };
}

function reqWithJwt(jwt, { url = 'https://admin.example/admin/users', extraHeaders = {} } = {}) {
  const headers = { ...extraHeaders };
  if (jwt !== undefined) headers[JWT_HEADER] = jwt;
  return new Request(url, { headers });
}

function fastOverrides(fetchImpl) {
  return { fetchImpl, cooldownDuration: 0, cacheMaxAge: Infinity };
}

test('P2.4-B2 1. a correctly signed service JWT is accepted', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims() });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), true);
});

test('P2.4-B2 2. a missing JWT is rejected (and the query string is never consulted)', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  assert.equal(await auth.authenticate(reqWithJwt(undefined)), false);

  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims() });
  const viaQuery = reqWithJwt(undefined, { url: `https://admin.example/admin/users?${JWT_HEADER}=${encodeURIComponent(jwt)}` });
  assert.equal(await auth.authenticate(viaQuery), false, 'a JWT in the query string must never authenticate');
});

test('P2.4-B2 3. an invalid signature is rejected', async () => {
  const key = await makeKey();
  const impostor = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  // Signed by a key never published in the JWKS, but claiming the real kid.
  const jwt = await signJwt({ privateKey: impostor.privateKey, kid: key.kid, claims: serviceClaims() });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 4. the wrong issuer is rejected', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims(), issuer: 'https://evil-team.cloudflareaccess.com' });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 5. the wrong audience is rejected', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims(), audience: 'b'.repeat(64) });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 6. an expired JWT is rejected', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const now = Math.floor(Date.now() / 1000);
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims(), iat: now - 7200, exp: now - 3600 });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 7. a JWT not yet valid (future nbf) is rejected', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const now = Math.floor(Date.now() / 1000);
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims(), nbf: now + 3600 });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 8. an unsupported algorithm (PS256) is rejected — only RS256 is ever accepted', async () => {
  const key = await makeKey();
  // A second, PS256-specific RSA key pair: WebCrypto keys are bound to one
  // algorithm, so testing "wrong alg" needs its own key, not a re-signed RS256
  // one. Whether or not its public half is even published is immaterial —
  // the algorithms: ['RS256'] restriction rejects it either way.
  const { publicKey: psPublic, privateKey: psPrivate } = await jose.generateKeyPair('PS256', { extractable: true });
  const psJwk = await jose.exportJWK(psPublic);
  const psKid = await jose.calculateJwkThumbprint(psJwk);
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk, { ...psJwk, kid: psKid, alg: 'PS256', use: 'sig' }] })));
  const jwt = await signJwt({ privateKey: psPrivate, kid: psKid, alg: 'PS256', claims: serviceClaims() });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 9. an unknown kid is rejected', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const jwt = await signJwt({ privateKey: key.privateKey, kid: 'no-such-key-id', claims: serviceClaims() });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 10. a missing/unreachable JWKS fails closed', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(failingFetch(503)));
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims() });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 11. signing key rotation is supported: an unknown kid triggers a refetch, which picks up the new key', async () => {
  const keyA = await makeKey();
  const keyB = await makeKey();
  const keysRef = { current: [keyA.jwk] };
  const calledUrls = [];
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch(keysRef, calledUrls)));

  const jwtA = await signJwt({ privateKey: keyA.privateKey, kid: keyA.kid, claims: serviceClaims() });
  assert.equal(await auth.authenticate(reqWithJwt(jwtA)), true, 'key A must work before rotation');

  // Rotate: key A is retired, key B takes over. The authenticator's cached
  // JWKS still only has key A; a JWT signed by key B's never-seen kid must
  // force a refetch rather than being rejected on a stale cache.
  keysRef.current = [keyB.jwk];
  const jwtB = await signJwt({ privateKey: keyB.privateKey, kid: keyB.kid, claims: serviceClaims() });
  assert.equal(await auth.authenticate(reqWithJwt(jwtB)), true, 'key B must work after rotation, without restarting the process');

  // And the JWKS was only ever fetched from the trusted, team-domain-derived
  // URL — never anything influenced by the token being verified.
  assert.ok(calledUrls.length >= 2, 'rotation must have triggered a second fetch');
  for (const url of calledUrls) assert.equal(url, JWKS_URL);
});

test('P2.4-B2 12. the wrong service Client ID is rejected even with a valid signature, issuer and audience', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims(OTHER_CLIENT_ID) });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 13. an ordinary Cloudflare Access user JWT (no common_name, correct audience) is rejected', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  // Shape of a real interactive-login JWT: identity is carried in `email`/
  // `sub` as the user's identity, never a `common_name`.
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: { email: 'someone@example.com', sub: 'someone@example.com' } });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
});

test('P2.4-B2 14. the right common_name with a non-empty (user) sub is rejected, and so is the reverse — neither field is trusted alone', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const jwt = await signJwt({
    privateKey: key.privateKey, kid: key.kid,
    claims: { common_name: SERVICE_CLIENT_ID, sub: 'not-the-service-token' },
  });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);

  // And the reverse: sub matches, common_name doesn't.
  const jwt2 = await signJwt({
    privateKey: key.privateKey, kid: key.kid,
    claims: { common_name: 'not-the-service-token', sub: SERVICE_CLIENT_ID },
  });
  assert.equal(await auth.authenticate(reqWithJwt(jwt2)), false);
});

test('P2.4-B2 15. missing or malformed production config fails closed at construction time', () => {
  for (const bad of [
    accessEnv({ ADMIN_ACCESS_TEAM_DOMAIN: undefined }),
    accessEnv({ ADMIN_ACCESS_TEAM_DOMAIN: 'not-a-team-domain.example' }),
    accessEnv({ ADMIN_ACCESS_AUD: undefined }),
    accessEnv({ ADMIN_ACCESS_AUD: 'not-hex' }),
    accessEnv({ ADMIN_ACCESS_SERVICE_CLIENT_ID: undefined }),
    accessEnv({ ADMIN_ACCESS_SERVICE_CLIENT_ID: 'no-dot-access-suffix' }),
  ]) {
    assert.throws(() => createAdminAuthenticator(bad), /admin_auth_unconfigured/);
  }
});

test('P2.4-B2 16. dev-token credentials never authenticate cloudflare-access mode, and dev-token mode itself is refused in a production configuration', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  // A well-formed dev-token Authorization header, no JWT header at all.
  const res = await auth.authenticate(reqWithJwt(undefined, { extraHeaders: { authorization: 'Bearer ' + 'x'.repeat(40) } }));
  assert.equal(res, false);

  // dev-token mode is rejected outright — fail closed at construction — once
  // ADMIN_ENV says this is a production configuration, regardless of Host.
  assert.throws(
    () => createAdminAuthenticator({ ADMIN_AUTH_MODE: 'dev-token', ADMIN_DEV_TOKEN: 'y'.repeat(40), ADMIN_ENV: 'production' }),
    /admin_auth_unconfigured/,
  );
  // Without ADMIN_ENV=production, the same config still builds (P2.4-B2
  // item 19 below exercises that it still authenticates correctly).
  assert.doesNotThrow(() => createAdminAuthenticator({ ADMIN_AUTH_MODE: 'dev-token', ADMIN_DEV_TOKEN: 'y'.repeat(40) }));
});

test('P2.4-B2 19. the existing dev-token mode still authenticates a correct local request', async () => {
  const token = 'z'.repeat(40);
  const auth = createAdminAuthenticator({ ADMIN_AUTH_MODE: 'dev-token', ADMIN_DEV_TOKEN: token });
  const ok = new Request('http://127.0.0.1/admin/users', { headers: { authorization: 'Bearer ' + token } });
  assert.equal(await auth.authenticate(ok), true);
  const wrong = new Request('http://127.0.0.1/admin/users', { headers: { authorization: 'Bearer ' + 'w'.repeat(40) } });
  assert.equal(await auth.authenticate(wrong), false);
});

test('P2.4-B2 20. an unauthorized cloudflare-access request never reaches route() — no Durable Object is ever touched, and no secret or user content leaks', async () => {
  const key = await makeKey();
  let doTouched = false;
  const touchGuard = () => { doTouched = true; throw new Error('a Durable Object must never be touched by an unauthorized request'); };
  const env = {
    ...accessEnv(),
    ACCESS_USER: { idFromName: touchGuard, get: touchGuard },
    ACCESS_REGISTRY: { idFromName: touchGuard, get: touchGuard },
  };
  const overrides = fastOverrides(jwksFetch({ current: [key.jwk] }));

  // Forged: wrong audience, otherwise well-formed and well-signed.
  const forged = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: serviceClaims(), audience: 'f'.repeat(64) });
  const res = await handleAdminRequest(
    new Request('https://admin.example/admin/users', { method: 'POST', headers: { [JWT_HEADER]: forged, 'content-type': 'application/json' }, body: JSON.stringify({ label: 'should-never-be-created' }) }),
    env,
    overrides,
  );
  assert.equal(res.status, 401);
  const text = await res.text();
  assert.equal(text, JSON.stringify({ error: 'unauthorized' }));
  assert.ok(!text.includes('should-never-be-created'));
  assert.equal(doTouched, false, 'route() must never run, so no Durable Object namespace method may be called');
});

// ---- P2.4-C: H-02 official Service Auth profile, L-05 required claims, M-05 JWKS reuse

// Claim sets mirroring Cloudflare's documented examples (values synthetic).
function officialServicePayload() {
  return { type: 'app', common_name: SERVICE_CLIENT_ID, sub: '' };
}
function officialUserPayload() {
  return {
    email: 'user@example.com', type: 'app', identity_nonce: '6ei69kawdKzMIAPF',
    sub: '7335d417-61da-459d-899c-0a01c76a2f94', country: 'US',
  };
}

test('P2.4-C H-02. a JWT shaped exactly like the Cloudflare service-token example (sub "", common_name = Client ID, aud as an array) is accepted', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: officialServicePayload(), audience: [AUD] });
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), true);
  assert.deepEqual(Object.keys(jose.decodeJwt(jwt)).sort(), ['aud', 'common_name', 'exp', 'iat', 'iss', 'sub', 'type']);
});

test('P2.4-C H-02. user JWTs and near-misses are rejected: the Cloudflare user example, a user JWT with a forged common_name, sub = Client ID (the old wrong shape), wrong/missing type, an email claim', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const sign = (claims) => signJwt({ privateKey: key.privateKey, kid: key.kid, claims, audience: [AUD], nbf: Math.floor(Date.now() / 1000) - 5 });
  const rejected = {
    'official user example': officialUserPayload(),
    'user JWT + forged common_name': { ...officialUserPayload(), common_name: SERVICE_CLIENT_ID },
    'sub = Client ID': { ...officialServicePayload(), sub: SERVICE_CLIENT_ID },
    'sub = user id': { ...officialServicePayload(), sub: '7335d417-61da-459d-899c-0a01c76a2f94' },
    'sub = one space': { ...officialServicePayload(), sub: ' ' },
    'sub = null': { ...officialServicePayload(), sub: null },
    'type missing': { common_name: SERVICE_CLIENT_ID, sub: '' },
    'type = org': { ...officialServicePayload(), type: 'org' },
    'email present': { ...officialServicePayload(), email: 'user@example.com' },
    'email empty': { ...officialServicePayload(), email: '' },
  };
  for (const [name, claims] of Object.entries(rejected)) {
    assert.equal(await auth.authenticate(reqWithJwt(await sign(claims))), false, name);
  }
});

test('P2.4-C L-05. a JWT missing any required claim (exp, iat, sub, common_name, aud, iss) or with a non-numeric exp is rejected', async () => {
  const key = await makeKey();
  const auth = createAdminAuthenticator(accessEnv(), fastOverrides(jwksFetch({ current: [key.jwk] })));
  const base = { privateKey: key.privateKey, kid: key.kid };
  const noSub = officialServicePayload(); delete noSub.sub;
  const noCommonName = officialServicePayload(); delete noCommonName.common_name;
  const cases = {
    'no exp': await signJwt({ ...base, claims: officialServicePayload(), exp: null }),
    'no iat': await signJwt({ ...base, claims: officialServicePayload(), iat: null }),
    'no sub': await signJwt({ ...base, claims: noSub }),
    'no common_name': await signJwt({ ...base, claims: noCommonName }),
    'no aud': await signJwt({ ...base, claims: officialServicePayload(), audience: null }),
    'no iss': await signJwt({ ...base, claims: officialServicePayload(), issuer: null }),
    'exp as a string': await new jose.SignJWT({ ...officialServicePayload(), exp: String(Math.floor(Date.now() / 1000) + 300) })
      .setProtectedHeader({ alg: 'RS256', kid: key.kid }).setIssuer(ISSUER).setAudience(AUD).setIssuedAt().sign(key.privateKey),
  };
  for (const [name, jwt] of Object.entries(cases)) {
    assert.equal(await auth.authenticate(reqWithJwt(jwt)), false, name);
  }
  // Control: the same key and claims with everything present still pass.
  assert.equal(await auth.authenticate(reqWithJwt(await signJwt({ ...base, claims: officialServicePayload() }))), true);
});

test('P2.4-C M-05. the JWKS is fetched once and reused across requests and authenticator instances (no cold verifier per request); rotation still works', async () => {
  const keyA = await makeKey();
  const keyB = await makeKey();
  const keysRef = { current: [keyA.jwk] };
  const calledUrls = [];
  // One overrides object = one isolate's worth of shared state, as in production.
  const overrides = { fetchImpl: jwksFetch(keysRef, calledUrls), cooldownDuration: 0, cacheMaxAge: Infinity };
  const jwtA = await signJwt({ privateKey: keyA.privateKey, kid: keyA.kid, claims: officialServicePayload() });

  for (let i = 0; i < 3; i++) {
    const auth = createAdminAuthenticator(accessEnv(), overrides); // a new authenticator per request, like the handler
    assert.equal(await auth.authenticate(reqWithJwt(jwtA)), true);
  }
  // Through the real handler path too.
  const fakeNs = { idFromName: () => 'registry', get: () => ({ list: async () => [] }) };
  const env = { ...accessEnv(), ACCESS_REGISTRY: fakeNs, ACCESS_USER: fakeNs };
  for (let i = 0; i < 2; i++) {
    const res = await handleAdminRequest(reqWithJwt(jwtA), env, overrides);
    assert.equal(res.status, 200);
  }
  assert.equal(calledUrls.length, 1, 'five requests, one JWKS fetch');

  // Rotation across the shared resolver: an unknown kid refetches once.
  keysRef.current = [keyB.jwk];
  const jwtB = await signJwt({ privateKey: keyB.privateKey, kid: keyB.kid, claims: officialServicePayload() });
  assert.equal(await createAdminAuthenticator(accessEnv(), overrides).authenticate(reqWithJwt(jwtB)), true);
  assert.equal(calledUrls.length, 2);
  for (const url of calledUrls) assert.equal(url, JWKS_URL, 'only the trusted, config-derived JWKS URL');

  // Isolation: separate overrides never share a cache with each other or with production.
  const otherCalls = [];
  const other = createAdminAuthenticator(accessEnv(), { fetchImpl: jwksFetch({ current: [keyA.jwk] }, otherCalls), cooldownDuration: 0, cacheMaxAge: Infinity });
  assert.equal(await other.authenticate(reqWithJwt(jwtA)), true);
  assert.equal(otherCalls.length, 1);
  const url = new URL(JWKS_URL);
  assert.equal(getJwksResolver(url), getJwksResolver(url), 'production reuses one resolver per trusted URL');
  assert.notEqual(getJwksResolver(url), getJwksResolver(url, overrides), 'a test resolver is never the production one');
  assert.notEqual(getJwksResolver(url), getJwksResolver(new URL('https://other-team.cloudflareaccess.com/cdn-cgi/access/certs')));
});

test('P2.4-C M-05. the JWKS request stays time-bounded and fails closed', async () => {
  const key = await makeKey();
  const hanging = (url, { signal } = {}) => new Promise((_, reject) => {
    signal?.addEventListener('abort', () => reject(new Error('aborted')));
  });
  const auth = createAdminAuthenticator(accessEnv(), { fetchImpl: hanging, timeoutDuration: 150, cooldownDuration: 0 });
  const jwt = await signJwt({ privateKey: key.privateKey, kid: key.kid, claims: officialServicePayload() });
  const started = Date.now();
  assert.equal(await auth.authenticate(reqWithJwt(jwt)), false);
  assert.ok(Date.now() - started < 3000, 'a hanging JWKS endpoint must not hang authentication');
});
