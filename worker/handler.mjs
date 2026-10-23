// VI Atlas private-access gate.
//
// Route table:
//   PUBLIC            GET  /login
//   PUBLIC            POST /auth/login
//   SESSION REQUIRED  POST /auth/logout
//   SESSION REQUIRED  everything else (all Atlas pages/assets)
//
// env.ASSETS.fetch(request) — the only call that can serve a static asset —
// is reached from exactly one place below, and only after validateSession()
// has returned a non-null session. At deploy time this must be paired with
// `run_worker_first = true` on the [assets] binding in wrangler.toml (see
// that file) so the Cloudflare platform itself cannot serve an asset before
// this handler runs.
import { validateKey, createSession, validateSession, deleteSession } from './auth.mjs';
import { parseCookie, sessionCookieHeader, clearedSessionCookieHeader } from './cookies.mjs';
import { loginPageHtml } from './loginPage.mjs';

export const SESSION_TTL_SECONDS = 60 * 60 * 12; // 12h — see docs/private-access.md for the revoke-latency trade-off this implies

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

  const token = parseCookie(request.headers.get('cookie'));
  const session = token ? await validateSession(env, token) : null;

  if (!session) return unauthorized(request, url);

  if (path === '/auth/logout' && method === 'POST') {
    await deleteSession(env, token);
    return new Response(null, {
      status: 302,
      headers: {
        location: new URL('/login', url.origin).toString(),
        'set-cookie': clearedSessionCookieHeader(),
      },
    });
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
  const keyRecord = rawKey ? await validateKey(env, rawKey) : null;

  // Deliberately identical response for "no such key", "revoked" and
  // "expired" — no oracle on which check failed.
  if (!keyRecord) {
    return new Response(JSON.stringify({ error: 'invalid_key' }), {
      status: 401,
      headers: { 'content-type': 'application/json' },
    });
  }

  const { token } = await createSession(env, keyRecord.hash, SESSION_TTL_SECONDS);
  return new Response(null, {
    status: 302,
    headers: {
      location: new URL('/', url.origin).toString(),
      'set-cookie': sessionCookieHeader(token, SESSION_TTL_SECONDS),
    },
  });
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
