// UA-2a identity gate: one request in, one ALLOW / DENY out. See README.md.
//
// Fixed order, first failure decides:
//   0. request shape, configured origin, protected prefix (no I/O yet)
//   1. session — via the configured session verifier only
//   2. route   — static table; application, resource and action from config
//   3. origin  — mutating methods must come from the configured origin
//   4. permissions — one fresh snapshot from the PermissionStore
//   5. Principal — built here, only from steps 1 and 4
//   6. authorize() — UA-1, deny by default
// Only outcome 'allow' lets an application run. Every failure, including a
// throw anywhere, is a DENY. Nothing is cached between requests.
//
// The gate reads exactly: request.method, request.url, and the `cookie` and
// `origin` headers. No other header, no body, no query parameter is read, so
// x-principal-*, x-ua-* or any client claim of identity cannot reach the
// Principal.

import { authorize, compilePolicy } from '../authz/index.mjs';
import { buildPrincipal, permissionVersionIn, userIdFromSession } from './principal.mjs';
import { MATCH, compileRoutes, isProtectedPath, matchRoute } from './routes.mjs';
import { boundaryOf, readSessionToken } from './sessionBoundary.mjs';

export const GATE_REASONS = Object.freeze({
  ALLOWED: 'allowed',
  NOT_PROTECTED: 'not_protected',
  MALFORMED_REQUEST: 'malformed_request',
  HOST_MISMATCH: 'host_mismatch',
  NO_SESSION: 'no_session',
  SESSION_INVALID: 'session_invalid',
  SESSION_UNAVAILABLE: 'session_unavailable',
  MALFORMED_PATH: 'malformed_path',
  ROUTE_NOT_FOUND: 'route_not_found',
  METHOD_NOT_ALLOWED: 'method_not_allowed',
  CROSS_ORIGIN: 'cross_origin',
  PERMISSIONS_UNAVAILABLE: 'permissions_unavailable',
  POLICY_INVALID: 'policy_invalid',
  FORBIDDEN: 'forbidden',
  INTERNAL_ERROR: 'internal_error',
});

const R = GATE_REASONS;
const STATUS = Object.freeze({
  [R.MALFORMED_REQUEST]: 400,
  [R.HOST_MISMATCH]: 400,
  [R.MALFORMED_PATH]: 400,
  [R.NO_SESSION]: 401,
  [R.SESSION_INVALID]: 401,
  [R.CROSS_ORIGIN]: 403,
  [R.FORBIDDEN]: 403,
  [R.ROUTE_NOT_FOUND]: 404,
  [R.METHOD_NOT_ALLOWED]: 405,
  [R.INTERNAL_ERROR]: 500,
  [R.SESSION_UNAVAILABLE]: 503,
  [R.PERMISSIONS_UNAVAILABLE]: 503,
  [R.POLICY_INVALID]: 503,
});

const METHOD = /^[A-Z]{1,16}$/;
const SAFE_METHODS = new Set(['GET', 'HEAD']);
const OBJECT_PROTO = Object.getPrototypeOf({});

function deny(reason, extra = {}) {
  return Object.freeze({ outcome: 'deny', status: STATUS[reason], reason, ...extra });
}

function header(request, name) {
  const headers = request.headers;
  if (!headers || typeof headers.get !== 'function') return null;
  const value = headers.get(name);
  return typeof value === 'string' ? value : null;
}

// The path exactly as it appears in request.url, and the parsed URL. A URL
// whose text does not start with its own serialized origin, or whose raw path
// differs from the parsed pathname, was not in canonical form.
function splitUrl(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (!url.startsWith(parsed.origin)) return { parsed, rawPath: null };
  const rest = url.slice(parsed.origin.length);
  const end = rest.search(/[?#]/);
  return { parsed, rawPath: end < 0 ? rest : rest.slice(0, end) };
}

function readSnapshot(value) {
  if (typeof value !== 'object' || value === null) return null;
  const proto = Object.getPrototypeOf(value);
  if (proto !== OBJECT_PROTO && proto !== null) return null;
  const version = Reflect.getOwnPropertyDescriptor(value, 'policyVersion');
  const document = Reflect.getOwnPropertyDescriptor(value, 'document');
  if (!version || !('value' in version) || !document || !('value' in document)) return null;
  if (!Number.isSafeInteger(version.value) || version.value < 1) return null;
  return { policyVersion: version.value, document: document.value };
}

export function createIdentityGate({ sessionVerifier, permissionStore, routes, expectedOrigin } = {}) {
  if (!sessionVerifier || typeof sessionVerifier.validateSession !== 'function') throw new Error('gate_unconfigured: sessionVerifier');
  if (!permissionStore || typeof permissionStore.snapshot !== 'function') throw new Error('gate_unconfigured: permissionStore');
  const table = compileRoutes(routes);
  if (!table.ok) throw new Error('gate_unconfigured: routes');
  let origin;
  try {
    origin = new URL(expectedOrigin).origin;
  } catch {
    throw new Error('gate_unconfigured: expectedOrigin');
  }
  if (origin !== expectedOrigin) throw new Error('gate_unconfigured: expectedOrigin');
  const validateSession = sessionVerifier.validateSession.bind(sessionVerifier);
  const snapshot = permissionStore.snapshot.bind(permissionStore);

  async function evaluate(request) {
    // 0. Shape, host and prefix. Nothing has been read from any store yet.
    if (typeof request !== 'object' || request === null) return deny(R.MALFORMED_REQUEST);
    const { method, url } = request;
    if (typeof method !== 'string' || !METHOD.test(method) || typeof url !== 'string') return deny(R.MALFORMED_REQUEST);
    const split = splitUrl(url);
    if (split === null) return deny(R.MALFORMED_REQUEST);
    const { parsed, rawPath } = split;
    if (!isProtectedPath(parsed.pathname) && rawPath !== null && !isProtectedPath(rawPath)) {
      return Object.freeze({ outcome: 'not_protected', reason: R.NOT_PROTECTED });
    }
    if (parsed.origin !== origin) return deny(R.HOST_MISMATCH);
    if (rawPath === null || rawPath !== parsed.pathname) return deny(R.MALFORMED_PATH);

    // 1. Session.
    const { token, problem } = readSessionToken(header(request, 'cookie'));
    if (problem !== null) return deny(problem === 'no_session' ? R.NO_SESSION : R.SESSION_INVALID);
    let projection;
    try {
      projection = await validateSession(token);
    } catch {
      return deny(R.SESSION_UNAVAILABLE);
    }
    if (projection === null || projection === undefined) return deny(R.SESSION_INVALID);
    const userId = userIdFromSession(projection);
    if (userId === null) return deny(R.SESSION_UNAVAILABLE);

    // 2. Route.
    const match = matchRoute(table.routes, method, rawPath);
    if (match.result === MATCH.MALFORMED || match.result === MATCH.NOT_PROTECTED) return deny(R.MALFORMED_PATH);
    if (match.result === MATCH.NOT_FOUND) return deny(R.ROUTE_NOT_FOUND);
    if (match.result === MATCH.METHOD_NOT_ALLOWED) return deny(R.METHOD_NOT_ALLOWED);
    const { route } = match;

    // 3. Origin for anything that can change state.
    if (!SAFE_METHODS.has(method) && header(request, 'origin') !== origin) return deny(R.CROSS_ORIGIN, { principalId: userId });

    // 4. A fresh permission snapshot.
    let snap;
    try {
      snap = readSnapshot(await snapshot());
    } catch {
      snap = null;
    }
    if (snap === null) return deny(R.PERMISSIONS_UNAVAILABLE, { principalId: userId });
    const compiled = compilePolicy(snap.document);
    if (!compiled.ok || compiled.policy.policyVersion !== snap.policyVersion) return deny(R.POLICY_INVALID, { principalId: userId });

    // 5–6. Principal and decision.
    const principal = buildPrincipal(userId, permissionVersionIn(snap.document, userId));
    const decision = authorize(principal, route.application, route.resourceId, route.action, compiled.policy);
    const context = { principalId: userId, route, decision };
    if (decision.decision !== 'ALLOW') return deny(R.FORBIDDEN, context);
    return Object.freeze({ outcome: 'allow', reason: R.ALLOWED, ...context });
  }

  return Object.freeze({
    sessionBoundary: boundaryOf(sessionVerifier),
    async authorizeRequest(request) {
      try {
        return await evaluate(request);
      } catch {
        return deny(R.INTERNAL_ERROR);
      }
    },
  });
}
