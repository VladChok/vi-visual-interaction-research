// VI Access Manager — OWNER-only local dashboard over worker/v2/store.mjs.
// Pure, framework-agnostic request handler (Workers-style Request/Response),
// independently testable without a real socket — mirrors how
// worker/handler.mjs and worker/v2/handler.mjs are tested.
//
// Not a public admin API: every /api/* call requires the startup owner
// token as a header (never an ambient cookie, so a third-party page cannot
// ride the browser's cookie jar to forge a request — the core CSRF
// defense), every request is checked against the expected Host header, and
// every state-changing call is additionally checked against the expected
// Origin. See manager/server.mjs for how the token/host/origin are derived
// and docs/private-access-v2.md for the full threat-model writeup.
import { managerPageHtml } from './page.mjs';

// The owner token is only ever accepted from the x-owner-token header — never
// from the URL — so it cannot leak into browser history, Referer or logs.
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
};

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function createManagerHandler({ store, ownerToken, origin, host, backendLabel = 'local JSON store' }) {
  function hasValidOwnerToken(request) {
    return constantTimeEqual(request.headers.get('x-owner-token'), ownerToken);
  }
  function hasValidHost(request) {
    return request.headers.get('host') === host;
  }
  // Only ever called for non-GET /api/* (see below): a state-changing call
  // must carry this exact Origin. A missing Origin is a denial, not an
  // exemption — the GET navigation case that used to excuse an absent header
  // never reaches this function in the first place.
  function hasValidOrigin(request) {
    return request.headers.get('origin') === origin;
  }

  return async function handleManagerRequest(request) {
    const url = new URL(request.url);

    if (!hasValidHost(request)) {
      return new Response('Forbidden (host)', { status: 403 });
    }

    // The page itself is a login screen plus an empty dashboard shell; it
    // carries no user data — everything is fetched from the token-gated
    // /api/* after the owner enters the token. Any ?token= query is ignored.
    if (url.pathname === '/' && request.method === 'GET') {
      return new Response(managerPageHtml({ backendLabel }), { headers: PAGE_HEADERS });
    }

    if (url.pathname.startsWith('/api/')) {
      if (!hasValidOwnerToken(request)) return json({ error: 'forbidden_token' }, 403);
      if (request.method !== 'GET' && !hasValidOrigin(request)) return json({ error: 'forbidden_origin' }, 403);
      return routeApi(url, request, store);
    }

    return new Response('Not found', { status: 404 });
  };
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'private, no-store',
      'referrer-policy': 'no-referrer',
    },
  });
}

// Allow-listed row for GET /api/state, same shape for both backends. Digests,
// raw keys, and session/device ids are never included — in the local store
// those ids ARE the cookie values.
function publicUserFields(user) {
  return { userId: user.userId, label: user.label, status: user.status };
}

function stateRow({ user, keys, device, session, lastLoginAt }) {
  return {
    user: publicUserFields(user),
    keys: keys.map(k => ({ keyId: k.keyId, status: k.status, expiresAt: k.expiresAt ?? null, claimedAt: k.claimedAt ?? null })),
    device: device ? { claimed: true, boundAt: device.boundAt ?? null } : null,
    session: session ? { status: session.status, lastSeenAt: session.lastSeenAt ?? null } : null,
    lastLoginAt: lastLoginAt ?? null,
  };
}

async function safeJson(request) {
  try { return await request.json(); } catch { return {}; }
}

async function routeApi(url, request, store) {
  const path = url.pathname;

  // Token check for the login screen. POST only, so it also passes the
  // Origin check; reaching here means the token header was already valid.
  if (path === '/api/login' && request.method === 'POST') {
    return json({ ok: true });
  }

  if (path === '/api/state' && request.method === 'GET') {
    if (typeof store.listUserStates === 'function') {
      return json({ users: (await store.listUserStates()).map(stateRow) });
    }
    const users = await store.listUsers();
    const detailed = await Promise.all(users.map(async (user) => {
      const session = user.activeSessionId ? await store.getSession(user.activeSessionId) : null;
      return stateRow({
        user,
        keys: await store.getKeysForUser(user.userId),
        device: await store.getDeviceForUser(user.userId),
        session,
        lastLoginAt: session?.createdAt ?? null,
      });
    }));
    return json({ users: detailed });
  }

  if (path === '/api/users' && request.method === 'POST') {
    const body = await safeJson(request);
    if (!body.label) return json({ error: 'label_required' }, 400);
    const { user, rawKey } = await store.createUser(String(body.label));
    return json({ user: publicUserFields(user), rawKey });
  }

  const actionMatch = path.match(/^\/api\/users\/([^/]+)\/(revoke-key|revoke-session|reset-device|replace-key|status)$/);
  if (actionMatch && request.method === 'POST') {
    const [, userId, action] = actionMatch;
    const body = await safeJson(request);

    if (action === 'revoke-key' && typeof store.revokeActiveKey === 'function') {
      const result = await store.revokeActiveKey(userId);
      return result.ok === false ? json({ error: result.error }, 404) : json({ ok: true });
    }

    if (action === 'revoke-session' && typeof store.revokeUserSession === 'function') {
      const result = await store.revokeUserSession(userId);
      return result.ok === false ? json({ error: result.error }, 404) : json({ ok: true });
    }

    if (action === 'revoke-key') {
      const keys = await store.getKeysForUser(userId);
      const active = keys.find(k => k.status !== 'revoked');
      if (!active) return json({ error: 'no_active_key' }, 404);
      await store.revokeKey(active.keyId);
      return json({ ok: true });
    }

    if (action === 'revoke-session') {
      const user = await store.getUser(userId);
      if (!user?.activeSessionId) return json({ error: 'no_active_session' }, 404);
      await store.revokeSession(user.activeSessionId);
      return json({ ok: true });
    }

    if (action === 'reset-device') {
      const result = await store.resetDevice(userId);
      if (!result.ok) return json({ error: 'user_not_found' }, 404);
      return json({ ok: true });
    }

    if (action === 'replace-key') {
      const result = await store.replaceKey(userId);
      if (!result.ok) return json({ error: 'user_not_found' }, 404);
      return json({ ok: true, rawKey: result.rawKey, key: { keyId: result.key.keyId, status: result.key.status, expiresAt: result.key.expiresAt } });
    }

    if (action === 'status') {
      if (body.status !== 'active' && body.status !== 'disabled') return json({ error: 'invalid_status' }, 400);
      const result = await store.setUserStatus(userId, body.status);
      if (!result.ok) return json({ error: 'user_not_found' }, 404);
      return json({ ok: true, user: publicUserFields(result.user) });
    }
  }

  return json({ error: 'not_found' }, 404);
}
