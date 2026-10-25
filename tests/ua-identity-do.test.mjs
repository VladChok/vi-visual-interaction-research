// UA-2a — the identity gate against the REAL AccessUser Durable Object,
// [real-DO-local]: local Wrangler runtime (Miniflare / workerd) via the
// existing harness in tests/do/ (unchanged). No Cloudflare account, login,
// remote binding or deploy is involved; this is not a Cloudflare check.
//
// The session verifier is the production adapter accessSessionVerifier(env)
// → createDurableObjectStore(env) → AccessUser.validateSession. Only the
// transport differs: the namespace's stubs are relayed through the test
// Worker's POST /call, as in tests/access-v2-do.test.mjs.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  accessSessionVerifier,
  createIdentityGate,
  createMemoryPermissionStore,
  GATE_REASONS as R,
  PRODUCTION_BOUNDARY,
  SESSION_COOKIE,
} from '../ua/identity/index.mjs';
import { createDurableObjectStore } from '../worker/v2/doStore.mjs';

// Local-only run: no usage metrics leave this machine.
process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CONFIG = 'tests/do/wrangler.test.jsonc';
// Fake, test-only value — not a real secret, used nowhere else.
const TEST_ROUTING_SECRET = 'test-only-routing-secret-not-used-anywhere-else';
const MINUTE = 60_000;
const ORIGIN = 'https://vi.example.test';
const START = '/apps/minecraft/servers/main/start';
const STATUS = '/apps/minecraft/servers/main/status';
const ROUTES = JSON.parse(fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-identity', 'routes.json'), 'utf8'));
const BASE = JSON.parse(fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-authz', 'base.policy.json'), 'utf8'));

let server;
let worker;

before(async () => {
  server = createTestHarness({ root, workers: [{ configPath: CONFIG, secrets: { ROUTING_SECRET: TEST_ROUTING_SECRET } }] });
  await server.listen();
  worker = server.getWorker();
});

after(async () => {
  await server?.close();
});

const newUserId = () => randomBytes(16).toString('base64url');

function stubFor(binding, userId) {
  return new Proxy({}, {
    get(_, method) {
      if (typeof method !== 'string' || method === 'then') return undefined;
      return async (...args) => {
        const res = await worker.fetch('http://test.local/call', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ binding, userId, method, args }),
        });
        const body = await res.json();
        if (body.error !== undefined) throw new Error(body.error);
        return body.value;
      };
    },
  });
}

// A DurableObjectNamespace look-alike for createDurableObjectStore: the
// production code builds the name 'user:<id>' and calls get(); the relay
// carries the call to that user's real object.
const namespaceFor = (binding) => ({
  idFromName: (name) => name,
  get: (name) => stubFor(binding, name.slice('user:'.length)),
});
const envFor = (binding = 'USER') => ({ ACCESS_USER: namespaceFor(binding), ROUTING_SECRET: TEST_ROUTING_SECRET });

// Minecraft player on minecraft:server/main for each given user.
function policyFor(players, version = 1) {
  return {
    schema: 'ua.policy/1',
    policyVersion: version,
    applications: BASE.applications,
    principals: Object.fromEntries(players.map((id) => [id, { permissionVersion: 1 }])),
    grants: players.map((id, i) => ({ grantId: `g-${i + 1}`, principalId: id, applicationId: 'minecraft', role: 'player', resourceId: 'minecraft:server/main' })),
  };
}

async function login(binding = 'USER') {
  const userId = newUserId();
  const stub = stubFor(binding, userId);
  const created = await stub.init(userId, 'test-user');
  assert.equal(created.ok, true);
  // Through the production adapter, as the Gateway logs in.
  const session = await createDurableObjectStore(envFor(binding)).authenticate(created.rawKey, null);
  assert.equal(session.ok, true);
  return { userId, stub, rawKey: created.rawKey, token: session.sessionToken, deviceToken: session.deviceToken };
}

function gateFor(users, { binding = 'USER', store } = {}) {
  const permissionStore = store ?? createMemoryPermissionStore(policyFor(users));
  const gate = createIdentityGate({ sessionVerifier: accessSessionVerifier(envFor(binding)), permissionStore, routes: ROUTES, expectedOrigin: ORIGIN });
  return { gate, store: permissionStore };
}

function request(method, pathname, token, headers = {}) {
  const h = new Headers(headers);
  if (token !== undefined) h.append('cookie', `${SESSION_COOKIE}=${token}`);
  if (method !== 'GET' && method !== 'HEAD' && !h.has('origin')) h.set('origin', ORIGIN);
  return new Request(ORIGIN + pathname, { method, headers: h });
}

test('[real-DO-local] valid AccessUser session + grant → ALLOW through the production boundary', async () => {
  const alice = await login();
  const { gate } = gateFor([alice.userId]);
  assert.equal(gate.sessionBoundary, PRODUCTION_BOUNDARY);
  const res = await gate.authorizeRequest(request('POST', START, alice.token));
  assert.equal(res.outcome, 'allow');
  assert.equal(res.principalId, alice.userId);
  assert.deepEqual([...res.decision.matchedGrants], ['g-1']);
});

test('[real-DO-local] no session, forged token, other user’s token shape → DENY 401', async () => {
  const alice = await login();
  const { gate } = gateFor([alice.userId]);
  assert.equal((await gate.authorizeRequest(request('GET', STATUS))).reason, R.NO_SESSION);
  const [, uid, tag, secret] = alice.token.split('.');
  const forged = [
    `vi2s.${uid}.${tag}.${'A'.repeat(43)}`, // right object, wrong secret: the DO refuses
    `vi2s.${newUserId()}.${tag}.${secret}`, // invented user: routing tag fails, no object contacted
    `vi2s.${uid}.${'B'.repeat(22)}.${secret}`, // wrong routing tag
    'vi2s.not-a-real-token',
  ];
  for (const token of forged) {
    const res = await gate.authorizeRequest(request('GET', STATUS, token));
    assert.equal(res.reason, R.SESSION_INVALID, token.slice(0, 12));
    assert.equal(res.status, 401);
  }
});

test('[real-DO-local] revoked session → next request DENY', async () => {
  const alice = await login();
  const { gate } = gateFor([alice.userId]);
  assert.equal((await gate.authorizeRequest(request('POST', START, alice.token))).outcome, 'allow');
  assert.deepEqual(await alice.stub.revokeSession(), { ok: true });
  const res = await gate.authorizeRequest(request('POST', START, alice.token));
  assert.equal(res.reason, R.SESSION_INVALID);
  assert.equal(res.status, 401);
});

test('[real-DO-local] logged-out session → DENY', async () => {
  const alice = await login();
  const { gate } = gateFor([alice.userId]);
  assert.deepEqual(await createDurableObjectStore(envFor()).logout(alice.token), { ok: true });
  assert.equal((await gate.authorizeRequest(request('GET', STATUS, alice.token))).reason, R.SESSION_INVALID);
});

test('[real-DO-local] expired session (idle TTL, controllable clock) → DENY', async () => {
  const alice = await login('CLOCKED_USER');
  const { gate } = gateFor([alice.userId], { binding: 'CLOCKED_USER' });
  assert.equal((await gate.authorizeRequest(request('GET', STATUS, alice.token))).outcome, 'allow');
  await alice.stub.advanceClock(31 * MINUTE);
  const res = await gate.authorizeRequest(request('GET', STATUS, alice.token));
  assert.equal(res.reason, R.SESSION_INVALID);
});

test('[real-DO-local] disabled user → DENY; re-enabling does not revive the old session', async () => {
  const alice = await login();
  const { gate } = gateFor([alice.userId]);
  assert.equal((await alice.stub.setStatus('disabled')).ok, true);
  assert.equal((await gate.authorizeRequest(request('POST', START, alice.token))).reason, R.SESSION_INVALID);
  assert.equal((await alice.stub.setStatus('active')).ok, true);
  assert.equal((await gate.authorizeRequest(request('POST', START, alice.token))).reason, R.SESSION_INVALID);
});

test('[real-DO-local] forged identity headers cannot borrow another user’s grant', async () => {
  const alice = await login();
  const bob = await login();
  // Only alice has the player grant.
  const store = createMemoryPermissionStore({ ...policyFor([alice.userId]), principals: { [alice.userId]: { permissionVersion: 1 }, [bob.userId]: { permissionVersion: 1 } } });
  const { gate } = gateFor([], { store });
  const forged = { 'x-principal-id': alice.userId, 'x-ua-principal': alice.userId, 'x-ua-resource': 'minecraft:server/main', 'x-ua-action': 'minecraft.server.start' };
  const res = await gate.authorizeRequest(request('POST', START, bob.token, forged));
  assert.equal(res.outcome, 'deny');
  assert.equal(res.principalId, bob.userId);
  assert.equal(res.decision.reason, 'no_grant');
});

test('[real-DO-local] missing grant and wrong application → DENY 403', async () => {
  const alice = await login();
  const store = createMemoryPermissionStore({ ...policyFor([]), principals: { [alice.userId]: { permissionVersion: 1 } } });
  const { gate } = gateFor([], { store });
  assert.equal((await gate.authorizeRequest(request('POST', START, alice.token))).decision.reason, 'no_grant');
  const { gate: g2 } = gateFor([alice.userId]);
  const atlas = await g2.authorizeRequest(request('GET', '/apps/atlas/sites/main', alice.token));
  assert.equal(atlas.status, 403);
  assert.equal(atlas.decision.reason, 'no_grant');
});

test('[real-DO-local] session store unavailable → DENY 503', async () => {
  const alice = await login();
  // Unknown binding: the relay refuses, the production adapter throws.
  const { gate } = gateFor([alice.userId], { binding: 'NOPE' });
  const res = await gate.authorizeRequest(request('GET', STATUS, alice.token));
  assert.equal(res.reason, R.SESSION_UNAVAILABLE);
  assert.equal(res.status, 503);
});

test('[real-DO-local] permission snapshot unavailable → DENY 503 after a valid session', async () => {
  const alice = await login();
  const { gate } = gateFor([], { store: { async snapshot() { throw new Error('down'); } } });
  const res = await gate.authorizeRequest(request('POST', START, alice.token));
  assert.equal(res.reason, R.PERMISSIONS_UNAVAILABLE);
  assert.equal(res.principalId, alice.userId);
});

test('[real-DO-local] concurrent permission updates with a real session', async () => {
  const alice = await login();
  const withGrant = (v) => (v % 2 === 0 ? policyFor([alice.userId], v) : { ...policyFor([], v), principals: { [alice.userId]: { permissionVersion: 1 } } });
  const store = createMemoryPermissionStore(withGrant(1));
  const { gate } = gateFor([], { store });
  const pending = [];
  for (let i = 0; i < 24; i++) {
    pending.push(gate.authorizeRequest(request('POST', START, alice.token)));
    if (i % 4 === 3) {
      const v = await store.currentVersion();
      assert.equal((await store.replace(withGrant(v + 1), v)).ok, true);
    }
  }
  for (const res of await Promise.all(pending)) {
    assert.ok(res.decision, res.reason);
    assert.equal(res.outcome === 'allow', res.decision.policyVersion % 2 === 0);
  }
});

test('[real-DO-local] existing Private Access behaviour is unchanged by the gate', async () => {
  const alice = await login();
  const { gate } = gateFor([alice.userId]);
  const direct = createDurableObjectStore(envFor());
  const before = await direct.validateSession(alice.token);
  for (let i = 0; i < 3; i++) await gate.authorizeRequest(request('GET', STATUS, alice.token));
  const after = await direct.validateSession(alice.token);
  // Same session, same user; the gate added no state of its own.
  assert.equal(after.userId, alice.userId);
  assert.equal(after.sessionId, before.sessionId);
  assert.equal(after.status, 'active');
  // Login replaces the session exactly as before: the old token stops working.
  const again = await direct.authenticate(alice.rawKey, alice.deviceToken);
  assert.equal(again.ok, true);
  assert.equal(await direct.validateSession(alice.token), null);
  assert.equal((await gate.authorizeRequest(request('GET', STATUS, alice.token))).reason, R.SESSION_INVALID);
  assert.equal((await gate.authorizeRequest(request('GET', STATUS, again.sessionToken))).outcome, 'allow');
  assert.deepEqual(await direct.logout(again.sessionToken), { ok: true });
});
