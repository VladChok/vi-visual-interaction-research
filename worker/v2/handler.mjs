// VI Access v0.2 request gate: claim-or-login against worker/v2/store.mjs's
// domain store, plus a device-identity cookie alongside the session cookie.
//
// Route table (identical shape to v0.1, see worker/handler.mjs):
//   PUBLIC            GET  /login
//   PUBLIC            POST /auth/login
//   SESSION REQUIRED  POST /auth/logout
//   SESSION REQUIRED  everything else
//
// env.ASSETS.fetch(request) is reached from exactly one place, only after
// env.STORE.validateSession() has returned a non-null session — same
// single-call-site discipline as v0.1's handler, now backed by the domain
// store instead of a flat KV lookup.
import { parseCookie, sessionCookieHeader, clearedSessionCookieHeader, deviceCookieHeader, SESSION_COOKIE, DEVICE_COOKIE } from './cookies.mjs';
import { loginPageHtml } from '../loginPage.mjs';

export async function handleRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (path === '/login' && method === 'GET') {
    return new Response(loginPageHtml(), { headers: { 'content-type': 'text/html; charset=utf-8' } });
  }

  if (path === '/auth/login' && method === 'POST') {
    return handleLogin(request, env, url);
  }

  const sessionToken = parseCookie(request.headers.get('cookie'), SESSION_COOKIE);
  const session = sessionToken ? await env.STORE.validateSession(sessionToken) : null;

  if (!session) return unauthorized(request, url);
  await env.STORE.touchSession(sessionToken);

  if (path === '/auth/logout' && method === 'POST') {
    await env.STORE.revokeSession(sessionToken);
    const response = new Response(null, { status: 302, headers: { location: new URL('/login', url.origin).toString() } });
    response.headers.append('set-cookie', clearedSessionCookieHeader());
    return response;
  }

  return env.ASSETS.fetch(request);
}

function unauthorized(request, url) {
  const accept = request.headers.get('accept') || '';
  if (request.method === 'GET' && accept.includes('text/html')) {
    return Response.redirect(new URL('/login', url.origin).toString(), 302);
  }
  return new Response(JSON.stringify({ error: 'unauthorized' }), {
    status: 401,
    headers: { 'content-type': 'application/json' },
  });
}

function invalidKeyResponse() {
  // Deliberately identical for "no such key", "revoked", "expired" and
  // "device mismatch" — no oracle on which check failed.
  return new Response(JSON.stringify({ error: 'invalid_key' }), {
    status: 401,
    headers: { 'content-type': 'application/json' },
  });
}

async function handleLogin(request, env, url) {
  if (env.AUTH_LOGIN_LIMITER) {
    const ip = request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || 'unknown';
    const allowed = await env.AUTH_LOGIN_LIMITER.check('login:' + ip);
    if (!allowed) {
      return new Response(JSON.stringify({ error: 'rate_limited' }), {
        status: 429,
        headers: { 'content-type': 'application/json' },
      });
    }
  }

  const rawKey = await readKeyFromBody(request);
  if (!rawKey) return invalidKeyResponse();

  const existingDeviceId = parseCookie(request.headers.get('cookie'), DEVICE_COOKIE);
  const result = await env.STORE.authenticate(rawKey, { deviceId: existingDeviceId });
  if (!result.ok) return invalidKeyResponse();

  const maxAgeSeconds = Math.max(1, Math.round((new Date(result.expiresAt).getTime() - Date.now()) / 1000));
  const response = new Response(null, { status: 302, headers: { location: new URL('/', url.origin).toString() } });
  response.headers.append('set-cookie', sessionCookieHeader(result.sessionId, maxAgeSeconds));
  response.headers.append('set-cookie', deviceCookieHeader(result.deviceId));
  return response;
}

async function readKeyFromBody(request) {
  const contentType = request.headers.get('content-type') || '';
  try {
    if (contentType.includes('application/json')) {
      const body = await request.json();
      return typeof body.key === 'string' ? body.key : '';
    }
    const form = await request.formData();
    const value = form.get('key');
    return typeof value === 'string' ? value : '';
  } catch {
    return '';
  }
}
