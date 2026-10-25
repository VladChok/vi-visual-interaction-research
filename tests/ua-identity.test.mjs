// UA-2a — local identity gate. Labels in test names:
//   [unit]             one module, with test doubles for everything around it
//   [mock-integration] gate + UA-1 + reference PermissionStore + a stateful
//                      test-double session verifier (not the AccessUser DO)
// The real AccessUser DO path is tests/ua-identity-do.test.mjs.
// No test here talks to Cloudflare; every token and id is synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  accessSessionVerifier,
  compileRoutes,
  createIdentityGate,
  createMemoryPermissionStore,
  GATE_REASONS as R,
  INJECTED_BOUNDARY,
  PRODUCTION_BOUNDARY,
  SESSION_COOKIE,
} from '../ua/identity/index.mjs';
import { isProtectedPath, matchRoute, MATCH } from '../ua/identity/routes.mjs';
import { buildPrincipal, permissionVersionIn, userIdFromSession } from '../ua/identity/principal.mjs';
import { readSessionToken } from '../ua/identity/sessionBoundary.mjs';
import { SESSION_COOKIE as GATEWAY_SESSION_COOKIE } from '../worker/v2/gateway.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const POLICY_TEXT = fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-authz', 'base.policy.json'), 'utf8');
const ROUTES = JSON.parse(fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-identity', 'routes.json'), 'utf8'));
const policy = () => JSON.parse(POLICY_TEXT);

const ORIGIN = 'https://vi.example.test';
const ALICE = 'fixtureAlice0000000000'; // player on minecraft:server/main
const BOB = 'fixtureBob000000000000'; // viewer on minecraft:server/main
const DAVE = 'fixtureDave00000000000'; // no grants
const START = '/apps/minecraft/servers/main/start';
const STATUS = '/apps/minecraft/servers/main/status';

const projection = (userId, extra = {}) => ({
  userId,
  sessionId: `session-of-${userId}`,
  deviceId: `device-of-${userId}`,
  status: 'active',
  createdAt: '2026-01-01T00:00:00.000Z',
  lastSeenAt: '2026-01-01T00:00:00.000Z',
  expiresAt: '2026-01-01T12:00:00.000Z',
  ...extra,
});

// Test double: a fixed token → projection table. Counts calls.
function fakeVerifier(table = {}) {
  const calls = [];
  return {
    calls,
    async validateSession(token) {
      calls.push(token);
      return Object.hasOwn(table, token) ? table[token] : null;
    },
  };
}

function countingStore(store) {
  const counter = { snapshots: 0 };
  return {
    counter,
    replace: (...a) => store.replace(...a),
    async snapshot() {
      counter.snapshots++;
      return store.snapshot();
    },
  };
}

const TOKENS = { 'test-token-alice': projection(ALICE), 'test-token-bob': projection(BOB), 'test-token-dave': projection(DAVE) };

function setup({ verifier = fakeVerifier(TOKENS), store = createMemoryPermissionStore(policy()) } = {}) {
  const counted = countingStore(store);
  const gate = createIdentityGate({ sessionVerifier: verifier, permissionStore: counted, routes: ROUTES, expectedOrigin: ORIGIN });
  return { gate, verifier, store, counter: counted.counter };
}

function request(method, pathname, { token, headers = {}, origin, body } = {}) {
  const h = new Headers(headers);
  if (token !== undefined) h.append('cookie', `${SESSION_COOKIE}=${token}`);
  if (origin !== undefined) h.set('origin', origin);
  else if (method !== 'GET' && method !== 'HEAD') h.set('origin', ORIGIN);
  return new Request(ORIGIN + pathname, { method, headers: h, body });
}

// A request-shaped object with an unnormalised URL (a Request would
// normalise it before the gate could see it).
const rawRequest = (method, url, headers = {}) => ({ method, url, headers: new Headers(headers) });

// ---------------------------------------------------------------- happy path

test('[unit] valid session + grant → ALLOW, Principal built by the gate', async () => {
  const { gate, verifier, counter } = setup();
  const res = await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice' }));
  assert.equal(res.outcome, 'allow');
  assert.equal(res.reason, R.ALLOWED);
  assert.equal(res.principalId, ALICE);
  assert.deepEqual(res.route, { application: 'minecraft', resourceId: 'minecraft:server/main', action: 'minecraft.server.start', effect: 'write', path: '/apps/minecraft/servers/:id/start' });
  assert.equal(res.decision.decision, 'ALLOW');
  assert.deepEqual([...res.decision.matchedGrants], ['g-001']);
  assert.deepEqual(verifier.calls, ['test-token-alice']);
  assert.equal(counter.snapshots, 1);
  assert.ok(Object.isFrozen(res) && Object.isFrozen(res.route) && Object.isFrozen(res.decision));

  const bob = await gate.authorizeRequest(request('GET', STATUS, { token: 'test-token-bob' }));
  assert.equal(bob.outcome, 'allow');
  assert.equal(bob.principalId, BOB);
});

// ------------------------------------------------------------------ sessions

test('[unit] no session cookie → DENY 401, no store is read', async () => {
  const { gate, verifier, counter } = setup();
  for (const req of [
    request('GET', STATUS),
    request('GET', STATUS, { headers: { cookie: 'vi2_session=test-token-alice' } }), // v0.2 dev cookie name is not this cookie
    request('GET', STATUS, { headers: { cookie: 'other=1' } }),
  ]) {
    const res = await gate.authorizeRequest(req);
    assert.equal(res.outcome, 'deny');
    assert.equal(res.status, 401);
    assert.equal(res.reason, R.NO_SESSION);
  }
  assert.equal(verifier.calls.length, 0);
  assert.equal(counter.snapshots, 0);
});

test('[unit] duplicate or garbled session cookie → DENY 401 session_invalid, verifier not called', async () => {
  const { gate, verifier } = setup();
  const cookies = [
    `${SESSION_COOKIE}=test-token-bob; ${SESSION_COOKIE}=test-token-alice`,
    `${SESSION_COOKIE}=test%2Dtoken%2Dalice`,
    `${SESSION_COOKIE}=`,
    `${SESSION_COOKIE}=a b`,
    `${SESSION_COOKIE}=${'a'.repeat(257)}`,
  ];
  for (const cookie of cookies) {
    const res = await gate.authorizeRequest(request('GET', STATUS, { headers: { cookie } }));
    assert.equal(res.reason, R.SESSION_INVALID, cookie);
    assert.equal(res.status, 401);
  }
  assert.equal(verifier.calls.length, 0);
});

test('[unit] session not valid at the boundary (unknown, revoked, expired, disabled user) → DENY 401', async () => {
  // The boundary answers null for every one of these; the gate cannot and
  // does not tell them apart.
  const { gate, counter } = setup();
  for (const token of ['test-token-unknown', 'test-token-revoked', 'test-token-expired', 'test-token-disabled']) {
    const res = await gate.authorizeRequest(request('GET', STATUS, { token }));
    assert.equal(res.outcome, 'deny');
    assert.equal(res.status, 401);
    assert.equal(res.reason, R.SESSION_INVALID);
  }
  assert.equal(counter.snapshots, 0);
});

test('[unit] session store unavailable → DENY 503, permissions never read', async () => {
  const verifier = { async validateSession() { throw new Error('storage_unavailable'); } };
  const { gate, counter } = setup({ verifier });
  const res = await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice' }));
  assert.equal(res.outcome, 'deny');
  assert.equal(res.status, 503);
  assert.equal(res.reason, R.SESSION_UNAVAILABLE);
  assert.equal(counter.snapshots, 0);

  const sync = setup({ verifier: { validateSession() { throw new Error('boom'); } } });
  assert.equal((await sync.gate.authorizeRequest(request('GET', STATUS, { token: 'x' }))).reason, R.SESSION_UNAVAILABLE);
});

test('[unit] a projection the boundary would never return → DENY 503, never a Principal', async () => {
  const odd = [
    projection(ALICE, { status: 'disabled' }),
    projection(ALICE, { status: 'revoked' }),
    projection('short'),
    projection(ALICE, { sessionId: '' }),
    { userId: ALICE },
    Object.defineProperty(projection(ALICE), 'userId', { get: () => ALICE, enumerable: true }),
    Object.assign(Object.create({ userId: ALICE }), { sessionId: 's', status: 'active' }),
    [ALICE],
    'fixtureAlice0000000000',
    true,
  ];
  for (const value of odd) {
    const { gate, counter } = setup({ verifier: fakeVerifier({ t: value }) });
    const res = await gate.authorizeRequest(request('GET', STATUS, { token: 't' }));
    assert.equal(res.reason, R.SESSION_UNAVAILABLE);
    assert.equal(res.status, 503);
    assert.equal(counter.snapshots, 0);
  }
});

// ------------------------------------------------------- forged identity etc.

test('[unit] forged identity headers are ignored: identity comes from the session only', async () => {
  const forged = {
    'x-principal-id': ALICE,
    'x-principal-context': JSON.stringify({ kind: 'user', id: ALICE, status: 'active', session: 'active', permissionVersion: 3 }),
    'x-ua-principal': ALICE,
    'x-ua-role': 'player',
    'x-ua-grant': 'g-001',
    'x-user-id': ALICE,
    'x-forwarded-user': ALICE,
    'cf-access-authenticated-user-email': 'alice@example.test',
    authorization: `Bearer ${ALICE}`,
  };
  const { gate } = setup();
  const bob = await gate.authorizeRequest(request('POST', START, { token: 'test-token-bob', headers: forged }));
  assert.equal(bob.outcome, 'deny');
  assert.equal(bob.status, 403);
  assert.equal(bob.principalId, BOB);
  assert.equal(bob.decision.reason, 'no_grant');

  const anon = await gate.authorizeRequest(request('POST', START, { headers: forged }));
  assert.equal(anon.reason, R.NO_SESSION);
  assert.equal(anon.principalId, undefined);
});

test('[unit] forged resource / action in headers, query or body are ignored: the route decides', async () => {
  const { gate } = setup();
  const forged = {
    'x-ua-application': 'minecraft',
    'x-ua-resource': 'minecraft:server/main',
    'x-ua-action': 'minecraft.server.status',
  };
  const q = '?resource=minecraft:server/main&action=minecraft.server.status&application=minecraft&principal=fixtureBob000000000000';
  const res = await gate.authorizeRequest(request('GET', `/apps/minecraft/servers/other/status${q}`, { token: 'test-token-bob', headers: forged }));
  assert.equal(res.outcome, 'deny');
  assert.equal(res.route.resourceId, 'minecraft:server/other');
  assert.equal(res.decision.reason, 'no_grant');

  // Body is never read: it is still unused after the decision.
  const body = JSON.stringify({ principal: { id: ALICE }, resource: 'minecraft:server/main', action: 'minecraft.server.status' });
  const post = request('POST', START, { token: 'test-token-bob', body, headers: { 'content-type': 'application/json' } });
  const r2 = await gate.authorizeRequest(post);
  assert.equal(r2.decision.action, 'minecraft.server.start');
  assert.equal(r2.decision.reason, 'no_grant');
  assert.equal(post.bodyUsed, false);
});

test('[unit] arbitrary caller arguments cannot supply a Principal', async () => {
  const { gate } = setup();
  const req = request('POST', START, { token: 'test-token-bob' });
  const extra = { kind: 'user', id: ALICE, status: 'active', session: 'active', permissionVersion: 3 };
  const res = await gate.authorizeRequest(req, extra, { principal: extra });
  assert.equal(res.principalId, BOB);
  assert.equal(res.outcome, 'deny');

  const shaped = rawRequest('POST', ORIGIN + START, { cookie: `${SESSION_COOKIE}=test-token-bob`, origin: ORIGIN });
  Object.assign(shaped, { principal: extra, principalContext: extra, userId: ALICE });
  const res2 = await gate.authorizeRequest(shaped);
  assert.equal(res2.principalId, BOB);
  assert.equal(res2.decision.reason, 'no_grant');
});

// ------------------------------------------------------------ grants, routes

test('[unit] missing grant → DENY 403 with the UA-1 decision', async () => {
  const { gate } = setup();
  const bob = await gate.authorizeRequest(request('POST', START, { token: 'test-token-bob' }));
  assert.equal(bob.status, 403);
  assert.equal(bob.reason, R.FORBIDDEN);
  assert.equal(bob.decision.decision, 'DENY');
  assert.equal(bob.decision.reason, 'no_grant');
  const dave = await gate.authorizeRequest(request('GET', STATUS, { token: 'test-token-dave' }));
  assert.equal(dave.decision.reason, 'no_grant');
  // A principal the policy does not know at all.
  const { gate: g2 } = setup({ verifier: fakeVerifier({ t: projection('unlistedUser0000000000') }) });
  const nobody = await g2.authorizeRequest(request('GET', STATUS, { token: 't' }));
  assert.equal(nobody.decision.reason, 'unknown_principal');
  assert.equal(nobody.status, 403);
});

test('[unit] wrong application → DENY', async () => {
  const { gate } = setup();
  // Alice holds minecraft grants only.
  const atlas = await gate.authorizeRequest(request('GET', '/apps/atlas/sites/main', { token: 'test-token-alice' }));
  assert.equal(atlas.decision.reason, 'no_grant');
  assert.equal(atlas.decision.applicationId, 'atlas');
  // An application with no route.
  const unknown = await gate.authorizeRequest(request('GET', '/apps/unknownapp/servers/main/status', { token: 'test-token-alice' }));
  assert.equal(unknown.reason, R.ROUTE_NOT_FOUND);
  assert.equal(unknown.status, 404);
  // A disabled application, even with a grant (g-006).
  const sandbox = await gate.authorizeRequest(request('GET', '/apps/sandbox/boxes/one/open', { token: 'test-token-alice' }));
  assert.equal(sandbox.decision.reason, 'application_disabled');
  // Another application's resource id in the path stays inside this route's application.
  const cross = await gate.authorizeRequest(request('GET', '/apps/minecraft/servers/atlas:site%2Fmain/status', { token: 'test-token-alice' }));
  assert.equal(cross.outcome, 'deny');
});

test('[unit] malformed and non-canonical routes → DENY, permissions never read', async () => {
  const { gate, counter } = setup();
  const auth = { cookie: `${SESSION_COOKIE}=test-token-alice` };
  const bad = [
    ['GET', `${ORIGIN}/apps/minecraft/servers/main/status/`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft//servers/main/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft/servers/m%61in/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft/servers/main%2Fstatus`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft/servers/./main/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft/servers/x/../main/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft/servers/%2e%2e/main/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft/servers/main;x/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps\\minecraft\\servers\\main\\status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/APPS/minecraft/servers/main/status`, R.ROUTE_NOT_FOUND],
    ['GET', `${ORIGIN}//apps/minecraft/servers/main/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/%61pps/minecraft/servers/main/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps%2Fminecraft/servers/main/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft/servers/${'a'.repeat(600)}/status`, R.MALFORMED_PATH],
    ['GET', `${ORIGIN}/apps/minecraft/servers/m.in/status`, R.ROUTE_NOT_FOUND],
    ['GET', `${ORIGIN}/apps/minecraft/servers/${'a'.repeat(65)}/status`, R.ROUTE_NOT_FOUND],
    ['GET', `${ORIGIN}/apps/minecraft/servers/main`, R.ROUTE_NOT_FOUND],
    ['GET', `${ORIGIN}/apps/minecraft/servers/main/status/extra`, R.ROUTE_NOT_FOUND],
    ['GET', `${ORIGIN}/apps`, R.ROUTE_NOT_FOUND],
    ['GET', `${ORIGIN}/apps/minecraft/servers/main/start`, R.METHOD_NOT_ALLOWED],
    ['DELETE', `${ORIGIN}/apps/minecraft/servers/main/start`, R.METHOD_NOT_ALLOWED],
    ['get', `${ORIGIN}/apps/minecraft/servers/main/status`, R.MALFORMED_REQUEST],
    ['GET', 'not a url', R.MALFORMED_REQUEST],
    ['GET', `https://evil.example.test/apps/minecraft/servers/main/status`, R.HOST_MISMATCH],
    ['GET', `HTTPS://VI.EXAMPLE.TEST/apps/minecraft/servers/main/status`, R.MALFORMED_PATH],
  ];
  for (const [method, url, reason] of bad) {
    const res = await gate.authorizeRequest(rawRequest(method, url, auth));
    assert.equal(res.outcome, 'deny', url);
    assert.equal(res.reason, reason, url);
  }
  for (const value of [null, undefined, 42, 'GET /apps', {}, { method: 'GET' }]) {
    assert.equal((await gate.authorizeRequest(value)).reason, R.MALFORMED_REQUEST);
  }
  assert.equal(counter.snapshots, 0);
});

test('[unit] paths outside /apps are not protected and cause no I/O', async () => {
  const { gate, verifier, counter } = setup();
  for (const p of ['/', '/app', '/appstore/minecraft', '/apps.json', '/site/apps/minecraft/servers/main/status', '/login']) {
    const res = await gate.authorizeRequest(request('GET', p, { token: 'test-token-alice' }));
    assert.equal(res.outcome, 'not_protected', p);
  }
  assert.equal(verifier.calls.length, 0);
  assert.equal(counter.snapshots, 0);
});

test('[unit] mutating requests need the configured origin', async () => {
  const { gate, counter } = setup();
  const cross = await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice', origin: 'https://evil.example.test' }));
  assert.equal(cross.reason, R.CROSS_ORIGIN);
  assert.equal(cross.status, 403);
  const none = await gate.authorizeRequest(rawRequest('POST', ORIGIN + START, { cookie: `${SESSION_COOKIE}=test-token-alice` }));
  assert.equal(none.reason, R.CROSS_ORIGIN);
  const nullOrigin = await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice', origin: 'null' }));
  assert.equal(nullOrigin.reason, R.CROSS_ORIGIN);
  assert.equal(counter.snapshots, 0);
});

// --------------------------------------------------------------- permissions

test('[unit] permission snapshot unavailable or unusable → DENY 503, no stale fallback', async () => {
  const good = createMemoryPermissionStore(policy());
  const variants = [
    [{ async snapshot() { throw new Error('down'); } }, R.PERMISSIONS_UNAVAILABLE],
    [{ snapshot() { throw new Error('down'); } }, R.PERMISSIONS_UNAVAILABLE],
    [{ async snapshot() { return null; } }, R.PERMISSIONS_UNAVAILABLE],
    [{ async snapshot() { return { document: policy() }; } }, R.PERMISSIONS_UNAVAILABLE],
    [{ async snapshot() { return { policyVersion: '7', document: policy() }; } }, R.PERMISSIONS_UNAVAILABLE],
    [{ async snapshot() { return Object.defineProperty({ document: policy() }, 'policyVersion', { get: () => 7 }); } }, R.PERMISSIONS_UNAVAILABLE],
    [{ async snapshot() { return { policyVersion: 7, document: { ...policy(), grants: 'all' } }; } }, R.POLICY_INVALID],
    [{ async snapshot() { return { policyVersion: 6, document: policy() }; } }, R.POLICY_INVALID],
  ];
  for (const [store, reason] of variants) {
    const gate = createIdentityGate({ sessionVerifier: fakeVerifier(TOKENS), permissionStore: store, routes: ROUTES, expectedOrigin: ORIGIN });
    const res = await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice' }));
    assert.equal(res.outcome, 'deny');
    assert.equal(res.reason, reason);
    assert.equal(res.status, 503);
  }

  // A store that worked once and then fails is not served from memory.
  let up = true;
  const flaky = { async snapshot() { if (!up) throw new Error('down'); return good.snapshot(); } };
  const gate = createIdentityGate({ sessionVerifier: fakeVerifier(TOKENS), permissionStore: flaky, routes: ROUTES, expectedOrigin: ORIGIN });
  assert.equal((await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice' }))).outcome, 'allow');
  up = false;
  assert.equal((await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice' }))).reason, R.PERMISSIONS_UNAVAILABLE);
});

test('[unit] a fresh snapshot per request: no caching', async () => {
  const { gate, store, counter } = setup();
  assert.equal((await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice' }))).outcome, 'allow');
  const doc = policy();
  doc.policyVersion = 8;
  doc.grants = doc.grants.filter((g) => g.grantId !== 'g-001');
  assert.equal((await store.replace(doc, 7)).ok, true);
  const after = await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice' }));
  assert.equal(after.outcome, 'deny');
  assert.equal(after.decision.reason, 'no_grant');
  assert.equal(after.decision.policyVersion, 8);
  assert.equal(counter.snapshots, 2);
});

test('[unit] the Principal carries the snapshot permissionVersion (which therefore cannot prove freshness)', async () => {
  const { gate, store } = setup();
  const doc = policy();
  doc.policyVersion = 8;
  doc.principals[ALICE].permissionVersion = 42;
  assert.equal((await store.replace(doc, 7)).ok, true);
  const res = await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice' }));
  // Same snapshot for Principal and policy → stale_permission_version cannot fire.
  assert.equal(res.outcome, 'allow');
  assert.equal(permissionVersionIn(doc, ALICE), 42);
  assert.equal(permissionVersionIn(doc, 'unlistedUser0000000000'), 0);
});

test('[unit] reference PermissionStore: CAS, whole-document validation, copies', async () => {
  const store = createMemoryPermissionStore(policy());
  const snap = await store.snapshot();
  snap.document.grants.push({ grantId: 'g-777', principalId: DAVE, applicationId: 'minecraft', role: 'player', resourceId: 'minecraft:server/main' });
  snap.document.policyVersion = 99;
  assert.equal((await store.snapshot()).document.grants.length, 6);
  assert.equal(await store.currentVersion(), 7);

  const next = policy();
  next.policyVersion = 8;
  assert.equal((await store.replace(next, 6)).reason, 'version_conflict');
  next.policyVersion = 9;
  assert.equal((await store.replace(next, 7)).reason, 'version_not_next');
  const broken = { ...policy(), policyVersion: 8, extra: true };
  assert.equal((await store.replace(broken, 7)).reason, 'invalid_policy');
  const cyclic = policy();
  cyclic.self = cyclic;
  assert.equal((await store.replace(cyclic, 7)).reason, 'invalid_policy');
  assert.equal(await store.currentVersion(), 7);

  next.policyVersion = 8;
  assert.deepEqual(await store.replace(next, 7), { ok: true, policyVersion: 8 });
  next.grants = [];
  assert.equal((await store.snapshot()).document.grants.length, 6, 'store keeps its own copy');
  assert.throws(() => createMemoryPermissionStore({ schema: 'nope' }), /invalid_initial_policy/);
});

// ------------------------------------------------------------- module parts

// A ua.routes/2 table over the fixture's effects list.
const table = (routes, effects = ROUTES.effects) => ({ schema: 'ua.routes/2', effects, routes });

test('[unit] routes: a table that could misroute is refused whole', () => {
  const base = ROUTES.routes[0];
  const bad = [
    [{ ...base, method: 'PUT' }],
    [{ ...base, method: 'get' }],
    [{ ...base, path: '/apps/atlas/servers/:id/status' }],
    [{ ...base, path: '/minecraft/servers/:id/status' }],
    [{ ...base, path: '/apps/minecraft/servers/:id/:id' }],
    [{ ...base, path: '/apps/minecraft/Servers/:id/status' }],
    [{ ...base, path: '/apps/minecraft/servers/:id/status/' }],
    [{ ...base, path: '/apps/:id/servers/x' }],
    [{ ...base, resource: 'atlas:site/:id' }],
    [{ ...base, resource: 'minecraft:server/fixed' }],
    [{ ...base, path: '/apps/minecraft/servers/main/status' }],
    [{ ...base, action: 'atlas.site.read' }],
    [{ ...base, application: 'Minecraft' }],
    [{ ...base, extra: 1 }],
    [Object.defineProperty({ ...base }, 'action', { get: () => base.action, enumerable: true })],
    [base, { ...base, path: '/apps/minecraft/servers/main/status' }],
    [base, { ...base, path: '/apps/minecraft/servers/:id/status' }],
    [base, { ...base, path: '/apps/minecraft/:id/main/status' }],
  ];
  for (const routes of bad) {
    const r = compileRoutes(table(routes));
    assert.equal(r.ok, false, JSON.stringify(routes));
    assert.ok(r.problems.length > 0);
  }
  for (const t of [null, [], { routes: [base] }, { schema: 'ua.routes/1', effects: ROUTES.effects, routes: [base] }, table([]), { ...table([base]), x: 1 }]) {
    assert.equal(compileRoutes(t).ok, false);
  }
  // Same path, different methods is allowed; a fixed resource without :id is allowed.
  const ok = compileRoutes(table([base, { ...base, method: 'HEAD' }, { ...base, path: '/apps/minecraft/main/status', resource: 'minecraft:server/main' }]));
  assert.equal(ok.ok, true);
  assert.ok(Object.isFrozen(ok.routes) && Object.isFrozen(ok.routes[0]));
  assert.throws(() => createIdentityGate({ sessionVerifier: fakeVerifier(), permissionStore: createMemoryPermissionStore(policy()), routes: table(bad[0]), expectedOrigin: ORIGIN }), /routes/);
});

// --------------------------------------------- UA2a-F01: read/write effect
// Up to dffd33d a table with GET → minecraft.server.start compiled, and the
// gate then skipped its origin check because GET is a safe method. The
// effect now comes only from the table's own effects list.

const STATUS_ROUTE = ROUTES.routes[0]; // GET → minecraft.server.status (read)
const START_ROUTE = ROUTES.routes[1]; // POST → minecraft.server.start (write)
const problemsOf = (t) => {
  const r = compileRoutes(t);
  return r.ok ? null : [...r.problems];
};

test('[unit] F01 GET + READ, HEAD + READ and POST + WRITE compile, with the effect on each route', () => {
  const r = compileRoutes(table([STATUS_ROUTE, { ...STATUS_ROUTE, method: 'HEAD' }, START_ROUTE]));
  assert.equal(r.ok, true);
  assert.deepEqual(r.routes.map((x) => [x.method, x.effect]), [['GET', 'read'], ['HEAD', 'read'], ['POST', 'write']]);
  assert.equal(compileRoutes(ROUTES).ok, true);
});

test('[unit] F01 GET + WRITE and HEAD + WRITE are refused whole', () => {
  const getStart = { ...START_ROUTE, method: 'GET' };
  const headStart = { ...START_ROUTE, method: 'HEAD' };
  // The pre-F01 attack: a read path pointed at a write action.
  const readPathWrite = { ...STATUS_ROUTE, action: 'minecraft.server.start' };
  for (const bad of [getStart, headStart, readPathWrite]) {
    const problems = problemsOf(table([bad]));
    assert.ok(problems, JSON.stringify(bad));
    assert.ok(problems.some((p) => p.endsWith('method_effect_mismatch')), problems.join());
    // One bad route refuses the table even beside good ones.
    const others = ROUTES.routes.filter((x) => x.path !== bad.path || x.method !== bad.method);
    assert.ok(problemsOf(table([...others, bad])));
  }
  assert.throws(() => createIdentityGate({ sessionVerifier: fakeVerifier(), permissionStore: createMemoryPermissionStore(policy()), routes: table([getStart]), expectedOrigin: ORIGIN }), /routes/);
});

test('[unit] F01 POST + READ is refused: each method carries exactly one effect', () => {
  const postStatus = { ...STATUS_ROUTE, method: 'POST' };
  assert.ok(problemsOf(table([postStatus])).some((p) => p.endsWith('method_effect_mismatch')));
});

test('[unit] F01 missing effect classification is refused', () => {
  const withoutStart = ROUTES.effects.filter((e) => e.action !== 'minecraft.server.start');
  assert.ok(problemsOf(table([START_ROUTE], withoutStart)).some((p) => p.endsWith('missing_effect')));
  // No effects list, an empty one, or a ua.routes/1 table.
  assert.ok(problemsOf({ schema: 'ua.routes/2', routes: [STATUS_ROUTE] }));
  assert.ok(problemsOf(table([STATUS_ROUTE], [])));
  assert.ok(problemsOf({ schema: 'ua.routes/1', routes: [STATUS_ROUTE] }));
  // The effect is never derived from the action name: 'atlas.site.read' is
  // unclassified here and is refused despite its name.
  assert.ok(problemsOf(table([ROUTES.routes[3]], [{ action: 'minecraft.server.status', effect: 'read' }])).some((p) => p.endsWith('missing_effect')));
});

test('[unit] F01 conflicting, duplicate or malformed classification is refused', () => {
  const conflicting = [...ROUTES.effects, { action: 'minecraft.server.start', effect: 'read' }];
  assert.ok(problemsOf(table(ROUTES.routes, conflicting)).some((p) => p.endsWith('conflicting_effect')));
  const conflictingFirst = [{ action: 'minecraft.server.start', effect: 'read' }, ...ROUTES.effects];
  assert.ok(problemsOf(table(ROUTES.routes, conflictingFirst)).some((p) => p.endsWith('conflicting_effect')));
  const duplicate = [...ROUTES.effects, { action: 'minecraft.server.status', effect: 'read' }];
  assert.ok(problemsOf(table(ROUTES.routes, duplicate)).some((p) => p.endsWith('duplicate_effect')));
  const malformed = [
    [{ action: 'minecraft.server.status', effect: 'READ' }],
    [{ action: 'minecraft.server.status', effect: 'admin' }],
    [{ action: 'minecraft.server.status' }],
    [{ action: 'minecraft.server.status', effect: 'read', extra: 1 }],
    [{ action: 'Minecraft.Server.Status', effect: 'read' }],
    [Object.defineProperty({ action: 'minecraft.server.status' }, 'effect', { get: () => 'read', enumerable: true })],
    [null],
    { 'minecraft.server.status': 'read' },
  ];
  for (const effects of malformed) assert.ok(problemsOf(table([STATUS_ROUTE], effects)), JSON.stringify(effects));
  // An effect outside read/write is refused as such, even for an action no
  // route uses: the classification is validated whole, not only where used.
  for (const effect of ['admin', 'READ', 'none', '']) {
    const extra = [...ROUTES.effects, { action: 'minecraft.world.reset', effect }];
    const problems = problemsOf(table(ROUTES.routes, extra));
    assert.ok(problems?.some((p) => p.endsWith('invalid_effect')), `${effect}: ${problems}`);
  }
  // The classification list is bounded: 256 entries compile, 257 do not.
  const filler = (n) => Array.from({ length: n }, (_, i) => ({ action: `minecraft.filler.a${i}`, effect: 'read' }));
  assert.equal(compileRoutes(table(ROUTES.routes, [...ROUTES.effects, ...filler(256 - ROUTES.effects.length)])).ok, true);
  assert.ok(problemsOf(table(ROUTES.routes, [...ROUTES.effects, ...filler(257 - ROUTES.effects.length)])).includes('$.effects: invalid_list'));
});

test('[unit] F01 no capability escalation: the request cannot supply or change the effect', async () => {
  const { gate, counter } = setup();
  const forged = { 'x-ua-effect': 'read', 'x-http-method-override': 'GET', 'x-ua-action': 'minecraft.server.status' };
  for (const method of ['GET', 'HEAD']) {
    const res = await gate.authorizeRequest(request(method, `${START}?effect=read`, { token: 'test-token-alice', headers: forged }));
    assert.equal(res.outcome, 'deny');
    assert.equal(res.reason, R.METHOD_NOT_ALLOWED);
    assert.equal(res.decision, undefined);
  }
  assert.equal(counter.snapshots, 0, 'a write action is never authorized through GET or HEAD');
  // A read classification grants nothing: Dave has no grant and stays denied.
  const dave = await gate.authorizeRequest(request('GET', STATUS, { token: 'test-token-dave', headers: { 'x-ua-effect': 'read' } }));
  assert.equal(dave.decision.reason, 'no_grant');
  // A write route still needs the configured origin.
  const cross = await gate.authorizeRequest(request('POST', START, { token: 'test-token-alice', origin: 'https://evil.example.test', headers: { 'x-ua-effect': 'read' } }));
  assert.equal(cross.reason, R.CROSS_ORIGIN);
  for (const r of compileRoutes(ROUTES).routes) assert.equal(r.effect, r.method === 'POST' ? 'write' : 'read', r.path);
});

test('[unit] F01 existing route authorization is unchanged', async () => {
  const { gate } = setup();
  const cases = [
    ['POST', START, 'test-token-alice', 'allow', null],
    ['GET', STATUS, 'test-token-bob', 'allow', null],
    ['POST', START, 'test-token-bob', 'deny', 'no_grant'],
    ['GET', STATUS, 'test-token-dave', 'deny', 'no_grant'],
    ['GET', '/apps/atlas/sites/main', 'test-token-alice', 'deny', 'no_grant'],
    ['GET', '/apps/sandbox/boxes/one/open', 'test-token-alice', 'deny', 'application_disabled'],
  ];
  for (const [method, p, token, outcome, reason] of cases) {
    const res = await gate.authorizeRequest(request(method, p, { token }));
    assert.equal(res.outcome, outcome, `${method} ${p}`);
    if (reason) assert.equal(res.decision.reason, reason);
    assert.equal(res.route.effect, method === 'POST' ? 'write' : 'read');
  }
});

test('[unit] routes: protected prefix and matching', () => {
  for (const p of ['/apps', '/apps/', '/APPS/x', '/Apps/x', '//apps/x', '\\apps\\x', '/%61pps/x', '/%2561pps/x', '/apps%2Fx', '/apps;x', '/apps?x', '/%zz', null]) {
    assert.equal(isProtectedPath(p), true, String(p));
  }
  for (const p of ['/', '/app', '/appstore', '/apps.json', '/apps-x/y', '/site/apps/x', '/%41BC']) {
    assert.equal(isProtectedPath(p), false, p);
  }
  const { routes } = compileRoutes(ROUTES);
  const m = matchRoute(routes, 'GET', '/apps/minecraft/servers/Main_01-x/status');
  assert.equal(m.result, MATCH.MATCHED);
  assert.equal(m.route.resourceId, 'minecraft:server/Main_01-x');
  assert.equal(matchRoute(routes, 'GET', '/apps/minecraft/backups/b1/restore').result, MATCH.METHOD_NOT_ALLOWED);
  assert.equal(matchRoute(routes, 'POST', '/apps/minecraft/backups/b1/restore').route.resourceId, 'minecraft:backup/b1');
});

test('[unit] principal: only from a well-formed projection, frozen, fixed fields', () => {
  assert.equal(userIdFromSession(projection(ALICE)), ALICE);
  assert.equal(userIdFromSession(projection(ALICE, { role: 'admin', permissionVersion: 99, kind: 'service' })), ALICE);
  assert.equal(userIdFromSession(null), null);
  assert.equal(userIdFromSession(projection(ALICE, { userId: `${ALICE}x` })), null);
  const p = buildPrincipal(ALICE, 3);
  assert.deepEqual(p, { kind: 'user', id: ALICE, status: 'active', session: 'active', permissionVersion: 3 });
  assert.ok(Object.isFrozen(p));
});

test('[unit] session boundary: production verifier is labelled, test doubles are not', () => {
  const fakeNamespace = { idFromName: (n) => n, get: () => { throw new Error('not contacted'); } };
  const prod = accessSessionVerifier({ ACCESS_USER: fakeNamespace, ROUTING_SECRET: 'test-only-routing-secret-not-used-anywhere-else' });
  const store = createMemoryPermissionStore(policy());
  assert.equal(createIdentityGate({ sessionVerifier: prod, permissionStore: store, routes: ROUTES, expectedOrigin: ORIGIN }).sessionBoundary, PRODUCTION_BOUNDARY);
  const lookalike = { validateSession: prod.validateSession };
  assert.equal(createIdentityGate({ sessionVerifier: lookalike, permissionStore: store, routes: ROUTES, expectedOrigin: ORIGIN }).sessionBoundary, INJECTED_BOUNDARY);
  assert.equal(createIdentityGate({ sessionVerifier: fakeVerifier(), permissionStore: store, routes: ROUTES, expectedOrigin: ORIGIN }).sessionBoundary, INJECTED_BOUNDARY);
  // The production adapter fails closed when unconfigured.
  assert.throws(() => accessSessionVerifier({}), /store_unconfigured/);
  assert.throws(() => accessSessionVerifier({ ACCESS_USER: fakeNamespace, ROUTING_SECRET: 'short' }), /store_unconfigured/);
  assert.ok(Object.isFrozen(prod));
});

test('[unit] session cookie is the Gateway session cookie', () => {
  assert.equal(SESSION_COOKIE, GATEWAY_SESSION_COOKIE);
  assert.deepEqual(readSessionToken(`a=1; ${SESSION_COOKIE}=vi2s.x.y.z; b=2`), { token: 'vi2s.x.y.z', problem: null });
  assert.equal(readSessionToken(null).problem, 'no_session');
  assert.equal(readSessionToken('').problem, 'no_session');
});

test('[unit] gate configuration fails closed', () => {
  const store = createMemoryPermissionStore(policy());
  const v = fakeVerifier();
  const cases = [
    {},
    { permissionStore: store, routes: ROUTES, expectedOrigin: ORIGIN },
    { sessionVerifier: v, routes: ROUTES, expectedOrigin: ORIGIN },
    { sessionVerifier: v, permissionStore: store, expectedOrigin: ORIGIN },
    { sessionVerifier: v, permissionStore: store, routes: ROUTES },
    { sessionVerifier: v, permissionStore: store, routes: ROUTES, expectedOrigin: `${ORIGIN}/` },
    { sessionVerifier: v, permissionStore: store, routes: ROUTES, expectedOrigin: 'not a url' },
  ];
  for (const c of cases) assert.throws(() => createIdentityGate(c), /gate_unconfigured/);
  assert.throws(() => createIdentityGate(), /gate_unconfigured/);
});

test('[unit] a throw anywhere is DENY internal_error, never an exception', async () => {
  const { gate } = setup();
  const evil = { get method() { throw new Error('x'); }, url: ORIGIN + STATUS };
  const res = await gate.authorizeRequest(evil);
  assert.equal(res.outcome, 'deny');
  assert.equal(res.reason, R.INTERNAL_ERROR);
  const badHeaders = { method: 'GET', url: ORIGIN + STATUS, headers: { get() { throw new Error('x'); } } };
  assert.equal((await gate.authorizeRequest(badHeaders)).reason, R.INTERNAL_ERROR);
});

// ---------------------------------------------------------- import boundary

const ID_DIR = path.join(root, 'ua', 'identity');
const importsOf = (text) => [...text.matchAll(/^\s*(?:import|export)\s[^;]*?from\s+['"]([^'"]+)['"]/gm)].map((m) => m[1]);

test('[unit] boundary: ua/identity imports only itself, UA-1’s public API and the session adapter', () => {
  const files = fs.readdirSync(ID_DIR).filter((f) => f.endsWith('.mjs'));
  assert.deepEqual(files.sort(), ['gate.mjs', 'index.mjs', 'permissionSnapshot.mjs', 'principal.mjs', 'routes.mjs', 'sessionBoundary.mjs']);
  for (const file of files) {
    const text = fs.readFileSync(path.join(ID_DIR, file), 'utf8');
    for (const spec of importsOf(text)) {
      const ok = spec.startsWith('./') || spec === '../authz/index.mjs' || (file === 'sessionBoundary.mjs' && spec === '../../worker/v2/doStore.mjs');
      assert.ok(ok, `${file} imports ${spec}`);
    }
    assert.doesNotMatch(text, /\bfetch\(|process\.env|\.json\(\)|\.text\(\)|\.formData\(\)|\.arrayBuffer\(\)|searchParams/, file);
  }
  // The gate reads only the cookie and origin headers.
  const gate = fs.readFileSync(path.join(ID_DIR, 'gate.mjs'), 'utf8');
  assert.deepEqual([...gate.matchAll(/header\(request, '([^']+)'\)/g)].map((m) => m[1]).sort(), ['cookie', 'origin']);
});

test('[unit] boundary: nothing in worker/, manager/ or scripts/ imports ua/identity', () => {
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]));
  for (const dir of ['worker', 'manager', 'scripts']) {
    for (const file of walk(path.join(root, dir)).filter((f) => /\.m?js$/.test(f))) {
      assert.doesNotMatch(fs.readFileSync(file, 'utf8'), /ua\/identity/, file);
    }
  }
});

// ---------------------------------------------------- mock integration

// Stateful test double with the boundary's semantics: a session is valid
// only if active, inside its TTL, its user active, and the user's current
// session. It is NOT the AccessUser DO; that runs in ua-identity-do.test.mjs.
function statefulVerifier() {
  let now = 0;
  const users = new Map();
  const sessions = new Map();
  let sessionCounter = 0;
  return {
    login(userId) {
      const token = `test-session-${++sessionCounter}`;
      const user = users.get(userId) ?? { status: 'active', current: null };
      if (user.current) sessions.get(user.current).status = 'replaced';
      user.current = token;
      users.set(userId, user);
      sessions.set(token, { userId, status: 'active', expiresAt: now + 1000 });
      return token;
    },
    revoke(token) { sessions.get(token).status = 'revoked'; },
    disable(userId) { users.get(userId).status = 'disabled'; },
    enable(userId) { users.get(userId).status = 'active'; },
    advance(ms) { now += ms; },
    async validateSession(token) {
      const s = sessions.get(token);
      if (!s || s.status !== 'active' || now > s.expiresAt) return null;
      const u = users.get(s.userId);
      if (!u || u.status !== 'active' || u.current !== token) return null;
      return projection(s.userId, { sessionId: token });
    },
  };
}

test('[mock-integration] session lifecycle: valid → ALLOW; revoked, expired, disabled, replaced → DENY on the next request', async () => {
  const sessions = statefulVerifier();
  const { gate } = setup({ verifier: sessions });
  const check = async (token) => (await gate.authorizeRequest(request('POST', START, { token }))).reason;

  const t1 = sessions.login(ALICE);
  assert.equal(await check(t1), R.ALLOWED);
  sessions.revoke(t1);
  assert.equal(await check(t1), R.SESSION_INVALID);

  const t2 = sessions.login(ALICE);
  assert.equal(await check(t2), R.ALLOWED);
  sessions.advance(1001);
  assert.equal(await check(t2), R.SESSION_INVALID);

  const t3 = sessions.login(ALICE);
  sessions.disable(ALICE);
  assert.equal(await check(t3), R.SESSION_INVALID);
  sessions.enable(ALICE);
  assert.equal(await check(t3), R.ALLOWED);

  const t4 = sessions.login(ALICE);
  assert.equal(await check(t3), R.SESSION_INVALID, 'replaced session');
  assert.equal(await check(t4), R.ALLOWED);
});

test('[mock-integration] grant revoked in the store → next request DENY', async () => {
  const sessions = statefulVerifier();
  const { gate, store } = setup({ verifier: sessions });
  const token = sessions.login(BOB);
  assert.equal((await gate.authorizeRequest(request('GET', STATUS, { token }))).outcome, 'allow');
  const doc = policy();
  doc.policyVersion = 8;
  doc.grants = doc.grants.filter((g) => g.principalId !== BOB);
  doc.principals[BOB].permissionVersion = 2;
  assert.equal((await store.replace(doc, 7)).ok, true);
  const res = await gate.authorizeRequest(request('GET', STATUS, { token }));
  assert.equal(res.outcome, 'deny');
  assert.equal(res.decision.reason, 'no_grant');
});

test('[mock-integration] concurrent permission updates: every decision matches one whole snapshot', async () => {
  // Bob's player grant on minecraft:server/main exists in even policy versions only.
  const withGrant = (version) => {
    const doc = policy();
    doc.policyVersion = version;
    if (version % 2 === 0) doc.grants.push({ grantId: 'g-200', principalId: BOB, applicationId: 'minecraft', role: 'player', resourceId: 'minecraft:server/main' });
    return doc;
  };
  const store = createMemoryPermissionStore(withGrant(7));
  // Yield a varying number of turns before each snapshot so requests and
  // updates interleave.
  let turn = 0;
  const yieldTurns = async (n) => { for (let k = 0; k < n; k++) await new Promise(setImmediate); };
  const slow = { async snapshot() { await yieldTurns(turn++ % 4); return store.snapshot(); } };
  const sessions = statefulVerifier();
  const token = sessions.login(BOB);
  const gate = createIdentityGate({ sessionVerifier: sessions, permissionStore: slow, routes: ROUTES, expectedOrigin: ORIGIN });

  const requests = [];
  const updates = [];
  for (let i = 0; i < 200; i++) {
    requests.push(gate.authorizeRequest(request('POST', START, { token })));
    if (i % 10 === 9) {
      await yieldTurns(1 + (i % 3));
      const v = await store.currentVersion();
      updates.push(await store.replace(withGrant(v + 1), v));
    }
  }
  const results = await Promise.all(requests);
  assert.ok(updates.every((u) => u.ok));
  const seen = new Set();
  for (const res of results) {
    const v = res.decision.policyVersion;
    seen.add(v);
    assert.equal(res.outcome === 'allow', v % 2 === 0, `version ${v} → ${res.outcome}`);
    if (res.outcome === 'allow') assert.deepEqual([...res.decision.matchedGrants], ['g-200']);
  }
  assert.ok(seen.size >= 2, `decisions should span several versions, saw ${[...seen]}`);

  // Two writers racing on the same base version: exactly one wins.
  const base = await store.currentVersion();
  const race = await Promise.all([store.replace(withGrant(base + 1), base), store.replace(withGrant(base + 1), base), store.replace(withGrant(base + 1), base)]);
  assert.equal(race.filter((r) => r.ok).length, 1);
  assert.equal(await store.currentVersion(), base + 1);
});

test('[mock-integration] documented non-atomicity: checks are two reads; in-flight requests are not cancelled', async () => {
  const store = createMemoryPermissionStore(policy());
  const sessions = statefulVerifier();
  const token = sessions.login(ALICE);
  const revokeGrant = async () => {
    const doc = policy();
    doc.policyVersion = (await store.currentVersion()) + 1;
    doc.grants = doc.grants.filter((g) => g.grantId !== 'g-001');
    return store.replace(doc, doc.policyVersion - 1);
  };

  // (a) Grant revoked after the session check but before the snapshot read:
  //     the snapshot is read after the revocation commits → DENY.
  let releaseA;
  const gateA = createIdentityGate({
    sessionVerifier: { async validateSession(t) { const p = await sessions.validateSession(t); await new Promise((r) => { releaseA = r; }); return p; } },
    permissionStore: store, routes: ROUTES, expectedOrigin: ORIGIN,
  });
  const pendingA = gateA.authorizeRequest(request('POST', START, { token }));
  await new Promise(setImmediate);
  assert.equal((await revokeGrant()).ok, true);
  releaseA();
  assert.equal((await pendingA).decision.reason, 'no_grant');

  // (b) Session revoked after its check passed but before the snapshot read:
  //     not re-checked → this request still ALLOWs (two separate reads).
  const store2 = createMemoryPermissionStore(policy());
  const token2 = sessions.login(ALICE);
  let releaseB;
  const gateB = createIdentityGate({
    sessionVerifier: sessions,
    permissionStore: { async snapshot() { await new Promise((r) => { releaseB = r; }); return store2.snapshot(); } },
    routes: ROUTES, expectedOrigin: ORIGIN,
  });
  const pendingB = gateB.authorizeRequest(request('POST', START, { token: token2 }));
  await new Promise(setImmediate);
  sessions.revoke(token2);
  releaseB();
  assert.equal((await pendingB).outcome, 'allow', 'in-flight request is not cancelled');
  // …and the very next request is denied.
  assert.equal((await gateB.authorizeRequest(request('POST', START, { token: token2 }))).reason, R.SESSION_INVALID);

  // (c) A request whose decision is already made stays made.
  const gateC = createIdentityGate({ sessionVerifier: sessions, permissionStore: store2, routes: ROUTES, expectedOrigin: ORIGIN });
  const token3 = sessions.login(ALICE);
  const done = await gateC.authorizeRequest(request('POST', START, { token: token3 }));
  sessions.revoke(token3);
  assert.equal(done.outcome, 'allow');
  assert.ok(Object.isFrozen(done));
  assert.equal((await gateC.authorizeRequest(request('POST', START, { token: token3 }))).reason, R.SESSION_INVALID);
});
