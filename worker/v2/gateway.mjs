// VI Access v0.2 — Cloudflare auth gateway in front of Workers Static Assets.
// Same route table and semantics as the local handler (worker/v2/handler.mjs,
// still used by scripts/serve-worker-v2.mjs), backed by the AccessUser
// Durable Objects through worker/v2/doStore.mjs.
//
//   PUBLIC            GET|HEAD /login         login page (inline, no assets)
//   PUBLIC            POST     /auth/login    claim or repeat login
//   SESSION REQUIRED  POST     /auth/logout
//   SESSION REQUIRED  GET|HEAD everything else → env.ASSETS.fetch()
//   anything else     405
//
// env.ASSETS.fetch() is reached from exactly one place, only after the
// session validated in its Durable Object. Every response leaves through
// withSecurityHeaders() with `Cache-Control: private, no-store`. Any storage
// or configuration failure becomes a generic 503 — never assets.
//
// P2.4-B3: POST /auth/login is additionally rate-limited (worker/rateLimit.mjs,
// M-03) — a no-op unless GATEWAY_RATE_LIMIT_MODE=enforced, in which case a
// missing LOGIN_RATE_LIMITER binding or RATE_LIMIT_IP_SALT fails closed the
// same way a missing routing secret does.
import { loginPageHtml } from '../loginPage.mjs';
import { randomToken } from '../auth.mjs';
import { parseCookie } from './cookies.mjs';
import { createDurableObjectStore } from './doStore.mjs';
import { checkRateLimit, hashedIpKey } from '../rateLimit.mjs';

export const SESSION_COOKIE = '__Host-vi2_session';
export const DEVICE_COOKIE = '__Host-vi2_device';
const DEVICE_MAX_AGE_SECONDS = 60 * 60 * 24 * 365; // dev default, OPEN decision 10.3
const MAX_LOGIN_BODY_BYTES = 4096;
// Not forwarded to the binding call (worker/rateLimit.mjs) — the real,
// documented contract fixes limit/period via wrangler.v2.jsonc's
// `ratelimits[].simple` at binding-creation time, not per call. Exported so
// a test can assert this value still matches that config, since nothing at
// runtime enforces the two staying in sync otherwise.
export const LOGIN_RATE_LIMIT = 10; // dev default, not an approved production policy
export const LOGIN_RATE_PERIOD_SECONDS = 60;

// P2.6 security headers. ATLAS_CSP covers every response except the login
// page: the Atlas is static HTML with external /app.js and /style.css only
// (no inline scripts or <style> blocks, no eval, no third-party origins).
// Its one inline need is `style="--swatch:…"` attributes, so style-src keeps
// 'unsafe-inline' for attributes while CSP3 browsers restrict <style>/<link>
// to 'self' through style-src-elem.
export const ATLAS_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "style-src-elem 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

// The login page is inline by design (it must render without assets, which
// all sit behind the session), so only its own nonce-tagged <style> and
// <script> may run, and it may only talk to /auth/login on this origin.
export function loginPageCsp(nonce) {
  return [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    "img-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

// Sent on every response: browsers ignore it over plain http (RFC 6797 §8.1),
// so local dev is unaffected. One year, no includeSubDomains/preload: those
// bind every subdomain of a future production domain and are that domain's
// decision.
export const HSTS = 'max-age=31536000';

export const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';

// `__Host-` requires Secure, Path=/ and no Domain: the cookie cannot be set or
// shadowed by a subdomain or an insecure response (session fixation guard).
// Path=/ is the gate's whole scope — every Atlas path needs the session.
function cookie(name, value, maxAgeSeconds) {
  return `${name}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

export async function handleGatewayRequest(request, env) {
  let response;
  try {
    response = await route(request, env);
  } catch {
    // Durable Object unavailable, binding or secret missing, SQLite or schema
    // fault: deny without detail.
    response = json({ error: 'unavailable' }, 503);
  }
  return withSecurityHeaders(request, response);
}

async function route(request, env) {
  const url = new URL(request.url);
  const { pathname } = url;
  const method = request.method;

  if (pathname === '/login') {
    if (method !== 'GET' && method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    const nonce = randomToken(18);
    return new Response(loginPageHtml({ nonce }), {
      headers: { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': loginPageCsp(nonce) },
    });
  }
  if (pathname === '/auth/login') {
    if (method !== 'POST') return methodNotAllowed('POST');
    return login(request, env, url);
  }
  if (pathname === '/auth/logout') {
    if (method !== 'POST') return methodNotAllowed('POST');
    return logout(request, env, url);
  }
  if (method !== 'GET' && method !== 'HEAD') return methodNotAllowed('GET, HEAD');

  const store = createDurableObjectStore(env);
  const sessionToken = parseCookie(request.headers.get('cookie'), SESSION_COOKIE);
  const session = sessionToken ? await store.validateSession(sessionToken) : null;
  if (!session) return unauthorized(request, Boolean(sessionToken));
  return env.ASSETS.fetch(request);
}

async function login(request, env, url) {
  if (!isSameOrigin(request, url)) return json({ error: 'forbidden' }, 403);

  // A production deployment (GATEWAY_ENV=production) must not be able to run
  // with rate limiting silently off: the mode has to be explicitly
  // "enforced" there too, or this fails closed exactly like a missing
  // binding would. Only outside production is "no rate-limit mode set" a
  // legitimate, working configuration (local/dev, unchanged since P2.4-B3).
  if (env.GATEWAY_ENV === 'production' && env.GATEWAY_RATE_LIMIT_MODE !== 'enforced') {
    return json({ error: 'unavailable' }, 503);
  }
  const rateLimit = await checkRateLimit({
    mode: env.GATEWAY_RATE_LIMIT_MODE,
    binding: env.LOGIN_RATE_LIMITER,
    key: await hashedIpKey(request, env.RATE_LIMIT_IP_SALT, 'login'),
    period: LOGIN_RATE_PERIOD_SECONDS,
  });
  if (!rateLimit.allowed) {
    if (rateLimit.reason === 'limited') return rateLimited(rateLimit.retryAfterSeconds);
    return json({ error: 'unavailable' }, 503); // misconfigured or unreachable limiter: fail closed, never skip the check
  }

  const store = createDurableObjectStore(env);
  const rawKey = await readKeyFromBody(request);
  if (rawKey === BODY_OVERSIZED) return payloadTooLarge();
  if (!rawKey) return invalidKey();

  const deviceToken = parseCookie(request.headers.get('cookie'), DEVICE_COOKIE);
  const result = await store.authenticate(rawKey, deviceToken);
  if (!result.ok) return invalidKey();

  // A fresh session token is always minted by the object; any session cookie
  // the client already had is ignored (no fixation).
  const maxAge = Math.max(1, Math.round((Date.parse(result.expiresAt) - Date.now()) / 1000));
  const response = new Response(null, { status: 302, headers: { location: new URL('/', url.origin).toString() } });
  response.headers.append('set-cookie', cookie(SESSION_COOKIE, result.sessionToken, maxAge));
  response.headers.append('set-cookie', cookie(DEVICE_COOKIE, result.deviceToken, DEVICE_MAX_AGE_SECONDS));
  return response;
}

async function logout(request, env, url) {
  if (!isSameOrigin(request, url)) return json({ error: 'forbidden' }, 403);
  const store = createDurableObjectStore(env);
  const sessionToken = parseCookie(request.headers.get('cookie'), SESSION_COOKIE);
  const session = sessionToken ? await store.validateSession(sessionToken) : null;
  if (!session) return unauthorized(request, Boolean(sessionToken));
  await store.logout(sessionToken);
  const response = new Response(null, { status: 302, headers: { location: new URL('/login', url.origin).toString() } });
  response.headers.append('set-cookie', cookie(SESSION_COOKIE, '', 0));
  return response;
}

function isSameOrigin(request, url) {
  return request.headers.get('origin') === url.origin;
}

// Sentinel: the body exceeded MAX_LOGIN_BODY_BYTES. Distinguished from an
// empty/invalid key so the gateway can answer 413 instead of folding an
// oversized request into the same response as a wrong key.
const BODY_OVERSIZED = Symbol('body_oversized');

// Reads the body as text without ever buffering more than maxBytes: the
// Content-Length header is a cheap first filter, but the actual guard is the
// running byte count across the stream, which also catches chunked bodies
// (no Content-Length) and a Content-Length that understates the real size.
// Reading stops — the reader is cancelled — the moment the count is exceeded.
async function readBoundedText(request, maxBytes) {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    try { await request.body?.cancel(); } catch {}
    return BODY_OVERSIZED;
  }
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    let step;
    try {
      step = await reader.read();
    } catch {
      return '';
    }
    if (step.done) break;
    total += step.value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch {}
      return BODY_OVERSIZED;
    }
    chunks.push(step.value);
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { buf.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(buf);
}

async function readKeyFromBody(request) {
  const text = await readBoundedText(request, MAX_LOGIN_BODY_BYTES);
  if (text === BODY_OVERSIZED) return BODY_OVERSIZED;
  try {
    const contentType = request.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const body = JSON.parse(text);
      return typeof body?.key === 'string' ? body.key : '';
    }
    if (contentType.includes('application/x-www-form-urlencoded')) {
      return new URLSearchParams(text).get('key') ?? '';
    }
    return '';
  } catch {
    return '';
  }
}

// Deliberately identical for unknown user, bad tag, wrong secret, revoked,
// expired, disabled and device mismatch — no oracle on which check failed.
function invalidKey() {
  return json({ error: 'invalid_key' }, 401);
}

function payloadTooLarge() {
  return json({ error: 'payload_too_large' }, 413);
}

// retryAfterSeconds is the limiter's own window size: the exact moment a
// caller's bucket clears isn't exposed by the binding, but the window is
// guaranteed to have rolled over by then, so it never understates the wait.
function rateLimited(retryAfterSeconds) {
  const response = json({ error: 'rate_limited' }, 429);
  response.headers.set('retry-after', String(retryAfterSeconds));
  return response;
}

function unauthorized(request, hadSessionCookie) {
  const accept = request.headers.get('accept') || '';
  const response = (request.method === 'GET' || request.method === 'HEAD') && accept.includes('text/html')
    ? new Response(null, { status: 302, headers: { location: new URL('/login', request.url).toString() } })
    : json({ error: 'unauthorized' }, 401);
  if (hadSessionCookie) response.headers.append('set-cookie', cookie(SESSION_COOKIE, '', 0));
  return response;
}

function methodNotAllowed(allow) {
  const response = json({ error: 'method_not_allowed' }, 405);
  response.headers.set('allow', allow);
  return response;
}

function json(body, status) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function withSecurityHeaders(request, response) {
  const url = new URL(request.url);
  // Only the gateway's own login page brings a (nonce) policy; every other
  // response — assets included — gets ATLAS_CSP, whatever it carried before.
  const ownPolicy = url.pathname === '/login' && response.headers.get('content-security-policy')?.includes("'nonce-");
  const secured = new Response(request.method === 'HEAD' ? null : response.body, response);
  secured.headers.set('cache-control', 'private, no-store');
  secured.headers.set('pragma', 'no-cache');
  secured.headers.append('vary', 'Cookie');
  secured.headers.set('x-content-type-options', 'nosniff');
  secured.headers.set('referrer-policy', 'no-referrer');
  secured.headers.set('x-robots-tag', 'noindex, nofollow');
  if (!ownPolicy) secured.headers.set('content-security-policy', ATLAS_CSP);
  secured.headers.set('x-frame-options', 'DENY');
  secured.headers.set('cross-origin-opener-policy', 'same-origin');
  secured.headers.set('cross-origin-resource-policy', 'same-origin');
  secured.headers.set('permissions-policy', PERMISSIONS_POLICY);
  secured.headers.set('strict-transport-security', HSTS);
  return secured;
}
