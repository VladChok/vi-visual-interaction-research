// VI Access v0.2 — Admin Worker API for the local Access Manager backend.
// A separate Worker, never part of the public Atlas gateway. Every request is
// authenticated first (worker/admin/auth.mjs) — unauthenticated callers get
// the same 401 on every path, so routes cannot be enumerated.
//
//   GET  /admin/users                       list (registry + each user's state)
//   POST /admin/users                       create user + first key (raw key once)
//   GET  /admin/users/:id                   one user's state
//   POST /admin/users/:id/revoke-key        revoke the live key (+ session)
//   POST /admin/users/:id/revoke-session
//   POST /admin/users/:id/reset-device
//   POST /admin/users/:id/replace-key       new key (raw key once); needs expectedKeyVersion
//   POST /admin/users/:id/status            { status: 'active' | 'disabled' }
//
// The registry only lists users; every decision is made by the user's own
// AccessUser object. Responses are allow-listed projections: no digests, no
// session or device tokens, no internal session/device ids. Only create and
// replace-key return a raw key, exactly once.
import { createAdminAuthenticator } from './auth.mjs';
import { randomToken } from '../auth.mjs';
import { isUserId } from '../v2/do/keyFormat.mjs';

const REQUEST_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const MAX_BODY_BYTES = 4096;
const MAX_LABEL_LENGTH = 200;
const ACTIONS = new Set(['revoke-key', 'revoke-session', 'reset-device', 'replace-key', 'status']);

export async function handleAdminRequest(request, env) {
  let response;
  try {
    const authenticator = createAdminAuthenticator(env);
    if (!env.ACCESS_USER || !env.ACCESS_REGISTRY) throw new Error('admin_unconfigured');
    response = (await authenticator.authenticate(request))
      ? await route(request, env)
      : json({ error: 'unauthorized' }, 401);
  } catch {
    response = json({ error: 'unavailable' }, 503);
  }
  response.headers.set('cache-control', 'private, no-store');
  response.headers.set('x-content-type-options', 'nosniff');
  return response;
}

async function route(request, env) {
  const parts = new URL(request.url).pathname.split('/').filter(Boolean);
  if (parts[0] !== 'admin' || parts[1] !== 'users' || parts.length > 4) return json({ error: 'not_found' }, 404);
  const registry = env.ACCESS_REGISTRY.get(env.ACCESS_REGISTRY.idFromName('registry'));

  if (parts.length === 2) {
    if (request.method === 'GET') return json({ users: await listUsers(env, registry) });
    if (request.method === 'POST') return createUser(request, env, registry);
    return methodNotAllowed('GET, POST');
  }

  const userId = parts[2];
  if (!isUserId(userId) || !(await registry.has(userId))) return json({ error: 'not_found' }, 404);
  const user = userStub(env, userId);

  if (parts.length === 3) {
    if (request.method !== 'GET') return methodNotAllowed('GET');
    const state = await user.getState();
    return state ? json(projectState(state)) : json({ error: 'not_found' }, 404);
  }

  const action = parts[3];
  if (!ACTIONS.has(action)) return json({ error: 'not_found' }, 404);
  if (request.method !== 'POST') return methodNotAllowed('POST');
  const body = await readJson(request);
  const response = await runAction(action, user, body);
  await registry.audit(action, userId, response.ok ? 'ok' : `http_${response.status}`);
  return response;
}

async function runAction(action, user, body) {
  if (action === 'revoke-key') {
    const state = await user.getState();
    const live = state?.keys.find(k => k.status === 'unused' || k.status === 'claimed');
    if (!live) return json({ error: 'no_active_key' }, 404);
    const result = await user.revokeKey(live.keyId);
    return result.ok ? json({ ok: true }) : json({ error: 'no_active_key' }, 404);
  }
  if (action === 'revoke-session') {
    const result = await user.revokeSession();
    return result.ok ? json({ ok: true }) : json({ error: 'no_active_session' }, 404);
  }
  if (action === 'reset-device') {
    const result = await user.resetDevice();
    return result.ok ? json({ ok: true }) : json({ error: 'not_found' }, 404);
  }
  if (action === 'replace-key') {
    const result = await user.replaceKey({ expectedKeyVersion: body.expectedKeyVersion });
    if (!result.ok) return json({ error: result.reason }, result.reason === 'version_conflict' ? 409 : 400);
    return json({ ok: true, rawKey: result.rawKey, key: projectKey(result.key) });
  }
  // status
  const result = await user.setStatus(body.status);
  if (!result.ok) return json({ error: result.reason }, result.reason === 'invalid_status' ? 400 : 404);
  return json({ ok: true, user: projectUser(result.user) });
}

async function createUser(request, env, registry) {
  const body = await readJson(request);
  const label = typeof body.label === 'string' ? body.label.trim() : '';
  if (!label || label.length > MAX_LABEL_LENGTH) return json({ error: 'invalid_label' }, 400);
  if (body.requestId !== undefined && !(typeof body.requestId === 'string' && REQUEST_ID_RE.test(body.requestId))) {
    return json({ error: 'invalid_request_id' }, 400);
  }
  const requestId = body.requestId ?? randomToken(16);
  const options = Number.isInteger(body.keyTtlSeconds) ? { keyTtlSeconds: body.keyTtlSeconds } : null;

  // Registry first: a creation that fails half-way stays visible as `pending`.
  const reservation = await registry.reserve(requestId, label);
  const init = await userStub(env, reservation.userId).init(reservation.userId, label, options);
  if (!init.ok) {
    if (init.reason === 'already_initialized') {
      await registry.markReady(reservation.userId);
      await registry.audit('create_user', reservation.userId, 'already_created');
      // The first key was shown once and cannot be recovered: use replace-key.
      return json({ error: 'already_created', userId: reservation.userId }, 409);
    }
    await registry.audit('create_user', reservation.userId, init.reason);
    return json({ error: init.reason }, 400);
  }
  await registry.markReady(reservation.userId);
  await registry.audit('create_user', reservation.userId, 'ok');
  return json({ user: projectUser(init.user), key: projectKey(init.key), rawKey: init.rawKey }, 201);
}

async function listUsers(env, registry) {
  const entries = await registry.list();
  return Promise.all(entries.map(async (entry) => {
    const state = await userStub(env, entry.userId).getState();
    if (!state) {
      return {
        user: { userId: entry.userId, label: entry.label, status: 'pending' },
        keys: [], device: null, session: null, lastLoginAt: null, registryState: entry.state,
      };
    }
    return { ...projectState(state), registryState: entry.state };
  }));
}

function userStub(env, userId) {
  return env.ACCESS_USER.get(env.ACCESS_USER.idFromName('user:' + userId));
}

function projectUser(u) {
  return { userId: u.userId, label: u.label, status: u.status, keyVersion: u.keyVersion, createdAt: u.createdAt, updatedAt: u.updatedAt };
}

function projectKey(k) {
  return { keyId: k.keyId, version: k.version, status: k.status, claimedAt: k.claimedAt, expiresAt: k.expiresAt, createdAt: k.createdAt };
}

function projectState(s) {
  return {
    user: projectUser(s.user),
    keys: s.keys.map(projectKey),
    device: s.device ? { claimed: true, boundAt: s.device.boundAt } : null,
    session: s.session
      ? { status: s.session.status, createdAt: s.session.createdAt, lastSeenAt: s.session.lastSeenAt, expiresAt: s.session.expiresAt }
      : null,
    lastLoginAt: s.lastLoginAt ?? null,
  };
}

async function readJson(request) {
  try {
    const text = await request.text();
    if (text.length > MAX_BODY_BYTES) return {};
    const value = JSON.parse(text || '{}');
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}

function methodNotAllowed(allow) {
  const response = json({ error: 'method_not_allowed' }, 405);
  response.headers.set('allow', allow);
  return response;
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
