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
//   GET  /admin/recovery                    pending users + unconfirmed audit rows
//   POST /admin/recovery/reconcile          idempotent: ready initialised pending users,
//                                           mark never-confirmed audit rows 'unconfirmed'
//   POST /admin/recovery/:id/complete       finish a pending creation (raw key once, only
//                                           if the user object was never initialised)
//
// The registry only lists users; every decision is made by the user's own
// AccessUser object. Responses are allow-listed projections: no digests, no
// session or device tokens, no internal session/device ids. Only create,
// replace-key and recovery-complete return a raw key, exactly once.
//
// P2.4-B4 (M-04) — recoverable creation, no cross-object transaction:
//   reserve (registry, opens audit) → init (AccessUser) → completeReady
//   (registry: ready + audit, one transaction). Once init has minted a key,
//   that raw key is delivered even if the registry step fails afterwards; the
//   response then says `registryState: "unconfirmed"` and reconcile finishes
//   the job. A retry with the same requestId never mints a second key: an
//   already-initialised user answers 409 `already_created` with
//   `recovery: "replace_key_required"` — replacing a lost key is always an
//   explicit OWNER replace-key. Other mutations open their audit row first
//   (no row → the operation does not run) and report `audit: "unconfirmed"`
//   if the row could not be closed afterwards.
//
// P2.4-B3: two independent, no-op-unless-enforced rate limits (M-03):
// ADMIN_AUTH_RATE_LIMITER throttles authentication *attempts* (before
// authenticate() runs — win or lose, an attempt is an attempt), keyed by a
// salted hash of the caller's IP; ADMIN_MUTATION_RATE_LIMITER throttles the
// DO-mutating routes only (create, revoke-*, reset-device, replace-key,
// status), keyed by a fixed scope — there is exactly one legitimate caller
// (the Manager's service identity) for this Worker, so the thing being
// bounded is total mutation volume, not any one caller's share of it.
import { createAdminAuthenticator } from './auth.mjs';
import { randomToken } from '../auth.mjs';
import { isUserId } from '../v2/do/keyFormat.mjs';
import { checkRateLimit, hashedIpKey } from '../rateLimit.mjs';

const REQUEST_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const MAX_BODY_BYTES = 4096;
const MAX_LABEL_LENGTH = 200;
// P2.6: upper bound for a key lifetime requested through this API (create and
// replace-key). Absent or null still means "no expiry".
export const MAX_KEY_TTL_SECONDS = 60 * 60 * 24 * 365;
const ACTIONS = new Set(['revoke-key', 'revoke-session', 'reset-device', 'replace-key', 'status']);
// Not forwarded to either binding call below — the real, documented
// contract fixes limit/period via wrangler.admin.jsonc's `ratelimits[].simple`
// at binding-creation time, not per call. Exported so a test can assert
// these values still match that config.
export const ADMIN_AUTH_RATE_LIMIT = 30; // dev default, not an approved production policy
export const ADMIN_MUTATION_RATE_LIMIT = 20;
export const ADMIN_RATE_PERIOD_SECONDS = 60;

// authenticatorOverrides is test-only (never passed by worker/admin/entry.mjs
// in production): it lets tests inject a JWKS fetch stub and a short cache/
// cooldown for the cloudflare-access mode without any real network call,
// while exercising the real request flow — including that an unauthorized
// caller never reaches route() and therefore never touches a Durable Object.
export async function handleAdminRequest(request, env, authenticatorOverrides = {}) {
  let response;
  try {
    // A production deployment (ADMIN_ENV=production — the same flag that
    // already forbids dev-token mode there, worker/admin/auth.mjs) must not
    // be able to run with rate limiting silently off: the mode has to be
    // explicitly "enforced" too, or every rate-limit-gated path below fails
    // closed before anything else runs — authenticate(), route(), and both
    // limiters. Outside production, "no rate-limit mode set" stays a
    // legitimate, working configuration (local/dev, unchanged since P2.4-B3).
    if (env.ADMIN_ENV === 'production' && env.ADMIN_RATE_LIMIT_MODE !== 'enforced') {
      throw new Error('rate_limiting_required_in_production');
    }
    const authRateLimit = await checkRateLimit({
      mode: env.ADMIN_RATE_LIMIT_MODE,
      binding: env.ADMIN_AUTH_RATE_LIMITER,
      key: await hashedIpKey(request, env.RATE_LIMIT_IP_SALT, 'admin_auth'),
      period: ADMIN_RATE_PERIOD_SECONDS,
    });
    if (!authRateLimit.allowed) {
      // A rate-limited or misconfigured limiter must deny before
      // authenticate() ever runs — that is the whole point of throttling
      // authentication *attempts* rather than only successes.
      response = authRateLimit.reason === 'limited' ? rateLimited(authRateLimit.retryAfterSeconds) : json({ error: 'unavailable' }, 503);
    } else {
      const authenticator = createAdminAuthenticator(env, authenticatorOverrides);
      if (!env.ACCESS_USER || !env.ACCESS_REGISTRY) throw new Error('admin_unconfigured');
      response = (await authenticator.authenticate(request))
        ? await route(request, env)
        : json({ error: 'unauthorized' }, 401);
    }
  } catch {
    response = json({ error: 'unavailable' }, 503);
  }
  response.headers.set('cache-control', 'private, no-store');
  response.headers.set('x-content-type-options', 'nosniff');
  return response;
}

async function checkMutationRateLimit(env) {
  return checkRateLimit({
    mode: env.ADMIN_RATE_LIMIT_MODE,
    binding: env.ADMIN_MUTATION_RATE_LIMITER,
    key: 'admin_mutations', // one fixed scope: bounds total mutation volume, not any one caller
    period: ADMIN_RATE_PERIOD_SECONDS,
  });
}

async function route(request, env) {
  const parts = new URL(request.url).pathname.split('/').filter(Boolean);
  if (parts[0] === 'admin' && parts[1] === 'recovery' && parts.length <= 4) return routeRecovery(request, env, parts);
  if (parts[0] !== 'admin' || parts[1] !== 'users' || parts.length > 4) return json({ error: 'not_found' }, 404);
  const registry = env.ACCESS_REGISTRY.get(env.ACCESS_REGISTRY.idFromName('registry'));

  if (parts.length === 2) {
    if (request.method === 'GET') return json({ users: await listUsers(env, registry) });
    if (request.method === 'POST') {
      const rateLimit = await checkMutationRateLimit(env);
      if (!rateLimit.allowed) return rateLimit.reason === 'limited' ? rateLimited(rateLimit.retryAfterSeconds) : json({ error: 'unavailable' }, 503);
      return createUser(request, env, registry);
    }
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
  const rateLimit = await checkMutationRateLimit(env);
  if (!rateLimit.allowed) return rateLimit.reason === 'limited' ? rateLimited(rateLimit.retryAfterSeconds) : json({ error: 'unavailable' }, 503);
  const body = await readJson(request);
  if (body === BODY_OVERSIZED) return payloadTooLarge();
  if (body === BODY_MALFORMED) return invalidJson();
  // No audit row, no operation: a security action never runs unrecorded.
  let auditId;
  try {
    ({ auditId } = await registry.beginAudit(action, userId));
  } catch {
    return json({ error: 'audit_unavailable' }, 503);
  }
  const response = await runAction(action, user, body);
  return closeAudit(registry, auditId, response);
}

// The operation already happened; a failed audit close must not hide that.
// The caller gets the real result plus `audit: "unconfirmed"`, and the row
// stays 'started' for reconcile to classify.
async function closeAudit(registry, auditId, response) {
  try {
    await registry.finishAudit(auditId, response.ok ? 'ok' : `http_${response.status}`);
    return response;
  } catch {
    const body = await response.json();
    return json({ ...body, audit: 'unconfirmed' }, response.status);
  }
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
    // Expiry is decided inside AccessUser (M-06): the old key's deadline is
    // inherited, and the optional keyTtlSeconds (P2.6) can only shorten it or
    // put a deadline on an unlimited key — the Admin API can never extend a
    // key's lifetime.
    const keyTtlSeconds = body.keyTtlSeconds ?? null;
    if (keyTtlSeconds !== null && !isValidKeyTtl(keyTtlSeconds)) return json({ error: 'invalid_ttl' }, 400);
    const result = await user.replaceKey({ expectedKeyVersion: body.expectedKeyVersion, ttlSeconds: keyTtlSeconds });
    if (result.reason === 'key_expired') {
      return json({ error: 'key_expired', recovery: 'extension_requires_explicit_owner_action' }, 409);
    }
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
  if (body === BODY_OVERSIZED) return payloadTooLarge();
  if (body === BODY_MALFORMED) return invalidJson();
  const label = typeof body.label === 'string' ? body.label.trim() : '';
  if (!label || label.length > MAX_LABEL_LENGTH) return json({ error: 'invalid_label' }, 400);
  if (body.requestId !== undefined && !(typeof body.requestId === 'string' && REQUEST_ID_RE.test(body.requestId))) {
    return json({ error: 'invalid_request_id' }, 400);
  }
  const requestId = body.requestId ?? randomToken(16);
  // An absent or null TTL is an explicit "no expiry"; anything else must be a
  // positive integer. (Before B4-F01 a malformed value silently became "no
  // expiry" — the opposite of what the caller asked for.)
  const keyTtlSeconds = body.keyTtlSeconds ?? null;
  if (keyTtlSeconds !== null && !isValidKeyTtl(keyTtlSeconds)) return json({ error: 'invalid_ttl' }, 400);

  // Registry first: a creation that fails half-way stays visible as `pending`.
  // If reserve() itself fails, nothing that grants access exists yet: 503,
  // and a retry with the same requestId starts over safely. The key policy is
  // recorded here, by the first attempt, and governs every later attempt.
  const reservation = await registry.reserve(requestId, label, keyTtlSeconds);
  const { userId, auditId } = reservation;
  if (reservation.reused && reservation.state === 'ready') {
    await finishAuditQuietly(registry, auditId, 'already_created');
    return alreadyCreated(userId);
  }
  return initialiseAndConfirm(env, registry, { userId, label: reservation.label, auditId, keyPolicy: reservation.keyPolicy });
}

const isPositiveInteger = (value) => Number.isInteger(value) && value > 0;
const isValidKeyTtl = (value) => isPositiveInteger(value) && value <= MAX_KEY_TTL_SECONDS;

// The recorded policy → AccessUser.init options. A 'ttl' policy passes the
// exact absolute deadline fixed at request time (P2.4-C: previously a
// rounded-down "seconds left", which shortened every key by up to a second
// and made a 1-second TTL fail outright), so a late retry or recovery can
// never outlive the original request; AccessUser re-checks the deadline in
// its own transaction and mints nothing once it has passed. 'unknown'
// (pre-v2 rows) is never guessed.
function keyOptionsFor(keyPolicy) {
  if (keyPolicy?.mode === 'none') return { ok: true, options: null };
  if (keyPolicy?.mode === 'ttl') {
    if (keyPolicy.expiresAtMs <= Date.now()) return { ok: false, error: 'key_ttl_elapsed', recovery: 'create_a_new_user' };
    return { ok: true, options: { keyExpiresAt: keyPolicy.expiresAtMs } };
  }
  return { ok: false, error: 'key_policy_unknown', recovery: 'complete_with_explicit_key_policy' };
}

// Shared by create (and its same-requestId retry) and recovery-complete.
async function initialiseAndConfirm(env, registry, { userId, label, auditId, keyPolicy }) {
  const keyOptions = keyOptionsFor(keyPolicy);
  if (!keyOptions.ok) {
    // No key may be minted under this policy. An object that already exists
    // needs no key, though — confirm it instead of reporting a policy error.
    if (await userStub(env, userId).getState()) {
      await confirmReadyQuietly(registry, userId, auditId, 'already_created');
      return alreadyCreated(userId);
    }
    await finishAuditQuietly(registry, auditId, keyOptions.error);
    return json({ error: keyOptions.error, userId, recovery: keyOptions.recovery }, 409);
  }
  const options = keyOptions.options;
  let init;
  try {
    init = await userStub(env, userId).init(userId, label, options);
  } catch {
    // Ambiguous: the object may or may not have committed. Retrying the same
    // requestId (or recovery-complete) settles it without a second key.
    await finishAuditQuietly(registry, auditId, 'init_unconfirmed');
    return json({ error: 'creation_incomplete', userId, recovery: 'retry_same_request_id' }, 503);
  }
  if (!init.ok) {
    if (init.reason === 'already_initialized') {
      // Created earlier, its raw key was shown once (or lost in transit) and
      // is not recoverable: confirm ready, never mint a replacement silently.
      await confirmReadyQuietly(registry, userId, auditId, 'already_created');
      return alreadyCreated(userId);
    }
    await finishAuditQuietly(registry, auditId, init.reason);
    if (init.reason === 'key_ttl_elapsed') return json({ error: 'key_ttl_elapsed', userId, recovery: 'create_a_new_user' }, 409);
    return json({ error: init.reason }, 400);
  }
  // From here the only copy of the raw key is in this response: deliver it
  // whatever the registry does next.
  const confirmed = await confirmReadyQuietly(registry, userId, auditId, 'ok');
  return json({
    user: projectUser(init.user),
    key: projectKey(init.key),
    rawKey: init.rawKey,
    registryState: confirmed ? 'ready' : 'unconfirmed',
    ...(confirmed ? {} : { recovery: 'reconcile_required' }),
  }, 201);
}

function alreadyCreated(userId) {
  return json({ error: 'already_created', userId, recovery: 'replace_key_required' }, 409);
}

// Registry follow-ups that must not turn a committed user operation into an
// error response. A false return is reported to the caller explicitly
// (registryState / audit "unconfirmed") and left for reconcile.
async function confirmReadyQuietly(registry, userId, auditId, outcome) {
  try {
    return (await registry.completeReady(userId, auditId, outcome)).ok === true;
  } catch {
    return false;
  }
}

async function finishAuditQuietly(registry, auditId, outcome) {
  try {
    return (await registry.finishAudit(auditId, outcome)).ok === true;
  } catch {
    return false;
  }
}

async function routeRecovery(request, env, parts) {
  const registry = env.ACCESS_REGISTRY.get(env.ACCESS_REGISTRY.idFromName('registry'));

  if (parts.length === 2) {
    if (request.method !== 'GET') return methodNotAllowed('GET');
    const pending = await registry.listPending();
    const pendingUsers = await Promise.all(pending.map(async (entry) => {
      const state = await userStub(env, entry.userId).getState();
      const liveKey = state?.keys.find(k => k.status === 'unused' || k.status === 'claimed') ?? null;
      return {
        userId: entry.userId,
        label: entry.label,
        createdAt: entry.createdAt,
        accessUser: state ? 'initialized' : 'not_initialized',
        keyStatus: liveKey ? liveKey.status : null,
        keyPolicy: entry.keyPolicy.mode,
        keyDeadline: entry.keyPolicy.expiresAtMs === null ? null : new Date(entry.keyPolicy.expiresAtMs).toISOString(),
        // What the OWNER can do next. Nothing here mints a key on its own.
        recovery: state
          ? (liveKey?.status === 'unused' ? 'reconcile; replace_key if the raw key was lost' : 'reconcile')
          : (entry.keyPolicy.mode === 'unknown' ? 'complete with an explicit keyPolicy' : 'complete'),
      };
    }));
    return json({ pendingUsers, unfinishedAudits: await registry.listUnfinishedAudits() });
  }

  if (request.method !== 'POST') return methodNotAllowed('POST');
  const rateLimit = await checkMutationRateLimit(env);
  if (!rateLimit.allowed) return rateLimit.reason === 'limited' ? rateLimited(rateLimit.retryAfterSeconds) : json({ error: 'unavailable' }, 503);
  const body = await readJson(request);
  if (body === BODY_OVERSIZED) return payloadTooLarge();
  if (body === BODY_MALFORMED) return invalidJson();

  if (parts.length === 3 && parts[2] === 'reconcile') {
    // Idempotent: only ever moves pending → ready for users whose object
    // really exists, and classifies never-closed audit rows. Never mints keys,
    // never initialises an object.
    const readied = [];
    const stillPending = [];
    for (const entry of await registry.listPending()) {
      const state = await userStub(env, entry.userId).getState();
      if (!state) {
        stillPending.push({ userId: entry.userId, reason: 'not_initialized' });
        continue;
      }
      await registry.completeReady(entry.userId, null, 'reconciled_ready');
      readied.push(entry.userId);
    }
    const { count } = await registry.markUnfinishedAuditsUnconfirmed();
    return json({ ok: true, readied, stillPending, auditsMarkedUnconfirmed: count });
  }

  if (parts.length === 4 && parts[3] === 'complete' && isUserId(parts[2])) {
    const entry = await registry.get(parts[2]);
    if (!entry) return json({ error: 'not_found' }, 404);
    if (entry.state === 'ready') return json({ error: 'already_ready', userId: entry.userId }, 409);

    // The key policy comes from the original request. Only a pre-v2 row,
    // whose policy is unknown, accepts the OWNER's explicit decision:
    //   { "keyPolicy": "none" }  or  { "keyPolicy": "ttl", "keyTtlSeconds": N }
    let keyPolicy = entry.keyPolicy;
    if (body.keyPolicy !== undefined) {
      if (keyPolicy.mode !== 'unknown') return json({ error: 'key_policy_fixed', userId: entry.userId }, 409);
      const decision = body.keyPolicy === 'none'
        ? { policy: 'none', seconds: null }
        : body.keyPolicy === 'ttl' && isValidKeyTtl(body.keyTtlSeconds)
          ? { policy: 'ttl', seconds: body.keyTtlSeconds }
          : null;
      if (!decision) return json({ error: 'invalid_key_policy' }, 400);
      ({ keyPolicy } = await registry.setKeyPolicy(entry.userId, decision.policy, decision.seconds));
    }

    const { auditId } = await registry.beginAudit('complete_creation', entry.userId);
    // Initialises only an object that was never initialised (raw key once,
    // under the recorded policy); an existing one is just confirmed ready —
    // 409 already_created tells the OWNER that a lost key needs an explicit
    // replace-key.
    return initialiseAndConfirm(env, registry, { userId: entry.userId, label: entry.label, auditId, keyPolicy });
  }

  return json({ error: 'not_found' }, 404);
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

// Sentinels distinguish "body too big" (413) from "body is not valid JSON"
// (400) from a legitimate empty body (treated as {}) — readJson() used to
// fold all three into {}, which silently fed a malformed request into the
// normal action logic instead of rejecting it up front.
const BODY_OVERSIZED = Symbol('body_oversized');
const BODY_MALFORMED = Symbol('body_malformed');

// Bounded text read: the Content-Length header is a cheap first filter, but
// the real guard is the running byte count across the stream, which also
// catches chunked bodies and an understated Content-Length. Reading stops —
// the reader is cancelled — the moment the count is exceeded.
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

async function readJson(request) {
  const text = await readBoundedText(request, MAX_BODY_BYTES);
  if (text === BODY_OVERSIZED) return BODY_OVERSIZED;
  if (text === '') return {};
  try {
    const value = JSON.parse(text);
    return value && typeof value === 'object' && !Array.isArray(value) ? value : BODY_MALFORMED;
  } catch {
    return BODY_MALFORMED;
  }
}

function payloadTooLarge() {
  return json({ error: 'payload_too_large' }, 413);
}

function invalidJson() {
  return json({ error: 'invalid_json' }, 400);
}

// retryAfterSeconds is the limiter's own window size — the binding doesn't
// expose exactly when a bucket clears, but the window is guaranteed to have
// rolled over by then, so it never understates the wait.
function rateLimited(retryAfterSeconds) {
  const response = json({ error: 'rate_limited' }, 429);
  response.headers.set('retry-after', String(retryAfterSeconds));
  return response;
}

function methodNotAllowed(allow) {
  const response = json({ error: 'method_not_allowed' }, 405);
  response.headers.set('allow', allow);
  return response;
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
