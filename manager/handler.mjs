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
import { randomToken } from '../worker/auth.mjs';
import { managerPageHtml } from './page.mjs';

// M-1: the page handles the owner token and one-time raw keys, so only its
// own inline <style>/<script> may run — identified by a nonce minted fresh
// for every page response (never reused, never derived from the owner token).
// Everything else is refused: no other script or style source, no eval, no
// inline event handlers, no plugins, no <base>, no framing; fetch only to
// this same origin; forms only post back here.
export function managerPageCsp(nonce) {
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

// JSON and error responses render nothing, so they allow nothing.
const NO_CONTENT_CSP = "default-src 'none'; frame-ancestors 'none'";

function pageHeaders(nonce) {
  return {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'content-security-policy': managerPageCsp(nonce),
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
  };
}

function plainText(body, status) {
  return new Response(body, {
    status,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': NO_CONTENT_CSP,
      'x-content-type-options': 'nosniff',
    },
  });
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// P2.6: same bound as the Admin Worker (worker/admin/handler.mjs). Absent or
// null means "no expiry"; anything else must be a whole number of seconds.
export const MAX_KEY_TTL_SECONDS = 60 * 60 * 24 * 365;
const INVALID_TTL = Symbol('invalid_ttl');

function parseKeyTtl(value) {
  if (value === undefined || value === null) return null;
  return Number.isInteger(value) && value > 0 && value <= MAX_KEY_TTL_SECONDS ? value : INVALID_TTL;
}

export function createManagerHandler({ store, ownerToken, origin, host, backendLabel = 'local JSON store' }) {
  // P2.6 double-submit guard: one state-changing call at a time per Manager.
  // A second click (or a second tab) while one is running gets 409 `busy`
  // instead of a second create or replace.
  let mutating = false;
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
      return plainText('Forbidden (host)', 403);
    }

    // The page itself is a login screen plus an empty dashboard shell; it
    // carries no user data — everything is fetched from the token-gated
    // /api/* after the owner enters the token. Any ?token= query is ignored.
    if (url.pathname === '/' && request.method === 'GET') {
      const nonce = randomToken(18);
      return new Response(managerPageHtml({ backendLabel, nonce }), { headers: pageHeaders(nonce) });
    }

    if (url.pathname.startsWith('/api/')) {
      if (!hasValidOwnerToken(request)) return json({ error: 'forbidden_token' }, 403);
      if (request.method !== 'GET' && !hasValidOrigin(request)) return json({ error: 'forbidden_origin' }, 403);
      if (request.method === 'GET' || url.pathname === '/api/login') return routeApi(url, request, store);
      if (mutating) return json({ error: 'busy' }, 409);
      mutating = true;
      try {
        return await routeApi(url, request, store);
      } finally {
        mutating = false;
      }
    }

    return plainText('Not found', 404);
  };
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'private, no-store',
      'referrer-policy': 'no-referrer',
      'content-security-policy': NO_CONTENT_CSP,
      'x-content-type-options': 'nosniff',
    },
  });
}

// Allow-listed row for GET /api/state, same shape for both backends. Digests,
// raw keys, and session/device ids are never included — in the local store
// those ids ARE the cookie values.
// P2.6: createdAt and keyVersion tell apart users that share a label.
function publicUserFields(user) {
  return {
    userId: user.userId, label: user.label, status: user.status,
    keyVersion: user.keyVersion ?? null, createdAt: user.createdAt ?? null,
  };
}

function stateRow({ user, keys, device, session, lastLoginAt, registryState }) {
  return {
    user: publicUserFields(user),
    keys: keys.map(k => ({
      keyId: k.keyId, version: k.version ?? null, status: k.status,
      createdAt: k.createdAt ?? null, expiresAt: k.expiresAt ?? null, claimedAt: k.claimedAt ?? null,
    })),
    device: device ? { claimed: true, boundAt: device.boundAt ?? null } : null,
    session: session ? { status: session.status, lastSeenAt: session.lastSeenAt ?? null, expiresAt: session.expiresAt ?? null } : null,
    lastLoginAt: lastLoginAt ?? null,
    ...(registryState ? { registryState } : {}),
  };
}

// P2.4-B4 recovery projections (DO mode): ids, labels, states and next steps
// only — never a raw key, digest or token.
function recoveryErrorFields(result) {
  return {
    error: result.error,
    ...(result.userId ? { userId: result.userId } : {}),
    ...(result.recovery ? { recovery: result.recovery } : {}),
  };
}

function recoveryView(data) {
  return {
    pendingUsers: (data.pendingUsers ?? []).map(p => ({
      userId: p.userId, label: p.label, createdAt: p.createdAt ?? null,
      accessUser: p.accessUser, keyStatus: p.keyStatus ?? null,
      keyPolicy: p.keyPolicy ?? 'unknown', keyDeadline: p.keyDeadline ?? null, recovery: p.recovery,
    })),
    unfinishedAudits: (data.unfinishedAudits ?? []).map(a => ({ auditId: a.auditId, at: a.at, action: a.action, userId: a.userId ?? null })),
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
    const keyTtlSeconds = parseKeyTtl(body.keyTtlSeconds);
    if (keyTtlSeconds === INVALID_TTL) return json({ error: 'invalid_ttl' }, 400);
    const created = await store.createUser(String(body.label), { keyTtlSeconds });
    if (created.ok === false) return json(recoveryErrorFields(created), created.status ?? 409);
    return json({
      user: publicUserFields(created.user),
      rawKey: created.rawKey,
      ...(created.registryState ? { registryState: created.registryState } : {}),
      ...(created.recovery ? { recovery: created.recovery } : {}),
    });
  }

  // P2.4-B4: OWNER recovery of incomplete creations (DO mode only; the local
  // JSON store has a single atomic create and nothing to recover).
  if (path === '/api/recovery' || path.startsWith('/api/recovery/')) {
    if (typeof store.getRecovery !== 'function') return json({ error: 'not_supported' }, 404);
    if (path === '/api/recovery' && request.method === 'GET') return json(recoveryView(await store.getRecovery()));
    if (path === '/api/recovery/reconcile' && request.method === 'POST') {
      const r = await store.reconcileRecovery();
      return json({ ok: true, readied: r.readied ?? [], stillPending: r.stillPending ?? [], auditsMarkedUnconfirmed: r.auditsMarkedUnconfirmed ?? 0 });
    }
    const complete = path.match(/^\/api\/recovery\/([^/]+)\/complete$/);
    if (complete && request.method === 'POST') {
      // Allow-listed OWNER decision, only meaningful for an unknown key policy.
      const body = await safeJson(request);
      const decision = {
        ...(body.keyPolicy !== undefined ? { keyPolicy: body.keyPolicy } : {}),
        ...(body.keyTtlSeconds !== undefined ? { keyTtlSeconds: body.keyTtlSeconds } : {}),
      };
      const r = await store.completeCreation(complete[1], decision);
      if (r.ok === false) return json(recoveryErrorFields(r), r.status ?? 409);
      return json({ ok: true, user: publicUserFields(r.user), rawKey: r.rawKey, registryState: r.registryState });
    }
    return json({ error: 'not_found' }, 404);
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
      // Compare-and-swap on the key version (F01). P2.6-R1: the page sends
      // the version the OWNER saw, so a stale or repeated attempt is refused
      // with 409 version_conflict instead of rotating again. Without one, the
      // local store's current version is used and the DO adapter reads its
      // own. ttlSeconds (P2.6) can only shorten an inherited deadline (M-06).
      const ttlSeconds = parseKeyTtl(body.keyTtlSeconds);
      if (ttlSeconds === INVALID_TTL) return json({ error: 'invalid_ttl' }, 400);
      const seen = body.expectedKeyVersion;
      if (seen !== undefined && !(Number.isInteger(seen) && seen > 0)) return json({ error: 'invalid_version' }, 400);
      const current = seen === undefined && typeof store.getUser === 'function' ? await store.getUser(userId) : null;
      const expectedKeyVersion = seen ?? current?.keyVersion;
      const result = await store.replaceKey(userId, { ...(expectedKeyVersion !== undefined ? { expectedKeyVersion } : {}), ttlSeconds });
      if (!result.ok) {
        // Local store reports `reason`, the DO adapter `error` (M-06: an
        // expired key is never silently re-issued).
        const error = result.reason ?? result.error ?? 'user_not_found';
        if (error === 'key_expired' || error === 'version_conflict') return json({ error }, 409);
        return json({ error: 'user_not_found' }, 404);
      }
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
