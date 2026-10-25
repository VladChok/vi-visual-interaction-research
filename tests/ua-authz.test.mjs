// UA-1 — Resource Authorization Core: the decision matrix U1–U18, the
// positive controls P1–P4, determinism and immutability. Pure in-process
// tests: no network, no Cloudflare, no Minecraft. A Principal here is a
// snapshot handed in by the test; nothing below proves that a real session
// was revoked — that is UA-2's integration.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { authorize, authorizeGrantChange, compilePolicy, REASONS } from '../ua/authz/index.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE = path.join(root, 'tests', 'fixtures', 'ua-authz', 'base.policy.json');
const fixtureBytes = fs.readFileSync(FIXTURE);

function deepFreeze(value) {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Reflect.ownKeys(value)) deepFreeze(value[key]);
  }
  return value;
}

const fixture = deepFreeze(JSON.parse(fixtureBytes.toString('utf8')));
const fixtureSnapshot = JSON.parse(fixtureBytes.toString('utf8'));
const clone = () => JSON.parse(JSON.stringify(fixture));

const compiled = compilePolicy(fixture);
assert.equal(compiled.ok, true, JSON.stringify(compiled.problems));
const policy = compiled.policy;

const ID = Object.freeze({
  alice: 'fixtureAlice0000000000',
  bob: 'fixtureBob000000000000',
  carol: 'fixtureCarol0000000000',
  dave: 'fixtureDave00000000000',
  erin: 'fixtureErin00000000000',
  nobody: 'fixtureNobody000000000',
});
const VERSION = Object.freeze({ alice: 3, bob: 1, carol: 2, dave: 0, erin: 5, nobody: 0 });

function principal(name, overrides = {}) {
  return { kind: 'user', id: ID[name], status: 'active', session: 'active', permissionVersion: VERSION[name], ...overrides };
}

const MAIN = 'minecraft:server/main';
const STATUS = 'minecraft.server.status';
const START = 'minecraft.server.start';

const can = (who, action = START, resource = MAIN, app = 'minecraft', p = policy) => authorize(who, app, resource, action, p);

function assertDeny(decision, reason) {
  assert.equal(decision.decision, 'DENY');
  assert.equal(decision.reason, reason);
  assert.deepEqual(decision.matchedGrants, []);
  assert.ok(Object.isFrozen(decision));
}

const addGrant = (grant) => ({
  op: 'add',
  grant: { grantId: 'g-100', principalId: ID.dave, applicationId: 'minecraft', role: 'viewer', resourceId: MAIN, ...grant },
});

test('UA-1 fixture principal ids are exactly 22 characters and match the grammar', () => {
  for (const id of Object.values(ID)) assert.match(id, /^[A-Za-z0-9_-]{22}$/);
  assert.equal(Object.hasOwn(fixture.principals, ID.nobody), false);
});

// ---- Positive controls: DENY must not be accidental. ----

test('P1 alice minecraft.server.start on minecraft:server/main → ALLOW granted [g-001]', () => {
  const d = can(principal('alice'));
  assert.deepEqual({ ...d, matchedGrants: [...d.matchedGrants] }, {
    decision: 'ALLOW',
    reason: REASONS.GRANTED,
    policyVersion: 7,
    principalId: ID.alice,
    applicationId: 'minecraft',
    resourceId: MAIN,
    action: START,
    matchedGrants: ['g-001'],
  });
  assert.ok(Object.isFrozen(d) && Object.isFrozen(d.matchedGrants));
});

test('P2 bob minecraft.server.status → ALLOW', () => {
  const d = can(principal('bob'), STATUS);
  assert.equal(d.decision, 'ALLOW');
  assert.deepEqual([...d.matchedGrants], ['g-002']);
});

test('P3 carol adds a viewer grant for dave on minecraft:server/main → ALLOW', () => {
  const d = authorizeGrantChange(principal('carol'), addGrant({}), policy);
  assert.equal(d.decision, 'ALLOW');
  assert.equal(d.reason, REASONS.GRANTED);
  assert.equal(d.principalId, ID.carol);
  assert.equal(d.applicationId, 'ua');
  assert.equal(d.resourceId, 'ua:application/minecraft');
  assert.equal(d.action, 'ua.grants.write');
  assert.deepEqual([...d.matchedGrants], ['g-003']);
});

test('P4 erin minecraft.server.status → ALLOW with both grants, sorted', () => {
  const d = can(principal('erin'), STATUS);
  assert.equal(d.decision, 'ALLOW');
  assert.deepEqual([...d.matchedGrants], ['g-004', 'g-005']);
  assert.deepEqual([...can(principal('erin'), START).matchedGrants], ['g-005']);
});

// ---- U1–U18. ----

test('U1 unknown principal (well-formed id, not in policy) → unknown_principal', () => {
  const d = can(principal('nobody'));
  assertDeny(d, REASONS.UNKNOWN_PRINCIPAL);
  assert.equal(d.principalId, ID.nobody);
});

test('U2 disabled principal → principal_disabled', () => {
  assertDeny(can(principal('alice', { status: 'disabled' })), REASONS.PRINCIPAL_DISABLED);
});

test('U3 revoked / expired / no session snapshot → session_inactive', () => {
  for (const session of ['revoked', 'expired', 'none']) {
    assertDeny(can(principal('alice', { session })), REASONS.SESSION_INACTIVE);
  }
});

test('U4 missing permission: dave has no grant → no_grant', () => {
  assertDeny(can(principal('dave'), STATUS), REASONS.NO_GRANT);
});

test('U5a wrong application: resource of minecraft under application atlas → resource_application_mismatch', () => {
  assertDeny(can(principal('alice'), STATUS, MAIN, 'atlas'), REASONS.RESOURCE_APPLICATION_MISMATCH);
});

test('U5b unknown application → unknown_application', () => {
  assertDeny(can(principal('alice'), 'nope.server.status', 'nope:server/main', 'nope'), REASONS.UNKNOWN_APPLICATION);
});

test('U5c disabled application → application_disabled, even with a grant', () => {
  assertDeny(can(principal('alice'), 'sandbox.box.open', 'sandbox:box/one', 'sandbox'), REASONS.APPLICATION_DISABLED);
});

test('U6a wrong resource: same type, other id → no_grant', () => {
  assertDeny(can(principal('alice'), START, 'minecraft:server/other'), REASONS.NO_GRANT);
});

test('U6b undeclared resource type → unknown_resource_type', () => {
  assertDeny(can(principal('alice'), START, 'minecraft:world/main'), REASONS.UNKNOWN_RESOURCE_TYPE);
});

test('U6c wildcard attempts in resource, action and application → malformed_input', () => {
  const alice = principal('alice');
  for (const resource of ['minecraft:server/*', 'minecraft:*/main', '*', 'minecraft:server/', 'minecraft:server/main/..', 'minecraft:server/ma?n']) {
    const d = can(alice, START, resource);
    assertDeny(d, REASONS.MALFORMED_INPUT);
    assert.equal(d.resourceId, null);
  }
  for (const action of ['minecraft.server.*', 'minecraft.*.start', '*', 'minecraft.server']) {
    assertDeny(can(alice, action), REASONS.MALFORMED_INPUT);
  }
  for (const app of ['*', 'mine*', '']) assertDeny(can(alice, START, MAIN, app), REASONS.MALFORMED_INPUT);
});

test('U7a wrong action: bob (viewer) cannot start → no_grant', () => {
  assertDeny(can(principal('bob'), START), REASONS.NO_GRANT);
});

test('U7b undeclared action → unknown_action', () => {
  assertDeny(can(principal('alice'), 'minecraft.server.explode'), REASONS.UNKNOWN_ACTION);
});

test('U7c action declared for another resource type → action_resource_mismatch', () => {
  assertDeny(can(principal('alice'), 'minecraft.backup.restore'), REASONS.ACTION_RESOURCE_MISMATCH);
});

test('U8 stale permissionVersion, one below and one above → stale_permission_version', () => {
  for (const permissionVersion of [VERSION.alice - 1, VERSION.alice + 1]) {
    assertDeny(can(principal('alice', { permissionVersion })), REASONS.STALE_PERMISSION_VERSION);
  }
});

test('U9a raw policy JSON or a look-alike instead of a CompiledPolicy → malformed_policy', () => {
  const alice = principal('alice');
  const lookAlike = { schema: policy.schema, policyVersion: policy.policyVersion };
  const failed = compilePolicy({});
  for (const p of [fixture, clone(), lookAlike, Object.freeze({ ...policy }), failed, failed.policy, null, undefined, 7]) {
    const d = authorize(alice, 'minecraft', MAIN, START, p);
    assertDeny(d, REASONS.MALFORMED_POLICY);
    assert.equal(d.principalId, null);
  }
  assertDeny(authorizeGrantChange(principal('carol'), addGrant({}), clone()), REASONS.MALFORMED_POLICY);
});

test('U10 two compatible grants for erin are not a conflict (compile ok, both matched)', () => {
  assert.equal(compilePolicy(clone()).ok, true);
  assert.deepEqual([...can(principal('erin'), STATUS).matchedGrants], ['g-004', 'g-005']);
});

test('U11a grant change without the right: bob → no_grant', () => {
  assertDeny(authorizeGrantChange(principal('bob'), addGrant({}), policy), REASONS.NO_GRANT);
});

test('U11b grant-admin of minecraft cannot change atlas → no_grant', () => {
  const change = addGrant({ applicationId: 'atlas', role: 'reader', resourceId: 'atlas:site/main' });
  assertDeny(authorizeGrantChange(principal('carol'), change, policy), REASONS.NO_GRANT);
});

test('U11c self-escalation: carol adds a grant for herself → self_grant', () => {
  const d = authorizeGrantChange(principal('carol'), addGrant({ principalId: ID.carol, role: 'player' }), policy);
  assertDeny(d, REASONS.SELF_GRANT);
});

test('U11d grants of the reserved ua application cannot be changed → reserved_application', () => {
  const change = addGrant({ principalId: ID.dave, applicationId: 'ua', role: 'grant-admin', resourceId: 'ua:application/minecraft' });
  assertDeny(authorizeGrantChange(principal('carol'), change, policy), REASONS.RESERVED_APPLICATION);
  assertDeny(authorizeGrantChange(principal('carol'), { op: 'remove', applicationId: 'ua', grantId: 'g-003' }, policy), REASONS.RESERVED_APPLICATION);
});

test('U11e unknown role / taken grantId / duplicate tuple / foreign or missing grant removal', () => {
  const carol = principal('carol');
  assertDeny(authorizeGrantChange(carol, addGrant({ role: 'admin' }), policy), REASONS.UNKNOWN_ROLE);
  assertDeny(authorizeGrantChange(carol, addGrant({ role: 'reader' }), policy), REASONS.UNKNOWN_ROLE);
  assertDeny(authorizeGrantChange(carol, addGrant({ grantId: 'g-001' }), policy), REASONS.GRANT_CONFLICT);
  assertDeny(authorizeGrantChange(carol, addGrant({ principalId: ID.bob }), policy), REASONS.GRANT_CONFLICT);
  assertDeny(authorizeGrantChange(carol, { op: 'remove', applicationId: 'minecraft', grantId: 'g-404' }, policy), REASONS.UNKNOWN_GRANT);
  assertDeny(authorizeGrantChange(carol, { op: 'remove', applicationId: 'minecraft', grantId: 'g-006' }, policy), REASONS.UNKNOWN_GRANT);
  const remove = authorizeGrantChange(carol, { op: 'remove', applicationId: 'minecraft', grantId: 'g-002' }, policy);
  assert.equal(remove.decision, 'ALLOW');
});

test('U11f recipient, resource and shape checks for a grant change', () => {
  const carol = principal('carol');
  assertDeny(authorizeGrantChange(carol, addGrant({ principalId: ID.nobody }), policy), REASONS.UNKNOWN_RECIPIENT);
  assertDeny(authorizeGrantChange(carol, addGrant({ resourceId: 'atlas:site/main' }), policy), REASONS.RESOURCE_APPLICATION_MISMATCH);
  assertDeny(authorizeGrantChange(carol, addGrant({ resourceId: 'minecraft:world/main' }), policy), REASONS.UNKNOWN_RESOURCE_TYPE);
  const malformed = [
    { ...addGrant({}), extra: true },
    { op: 'add', grant: { ...addGrant({}).grant, effect: 'allow' } },
    { op: 'add', grant: { ...addGrant({}).grant, resourceId: 'minecraft:server/*' } },
    { op: 'replace', grant: addGrant({}).grant },
    { op: 'remove', applicationId: 'minecraft', grantId: 'g-002', reason: 'x' },
    { op: 'remove', grantId: 'g-002' },
    null,
    [],
    'add',
  ];
  for (const change of malformed) assertDeny(authorizeGrantChange(carol, change, policy), REASONS.MALFORMED_INPUT);
});

test('U11g a disabled, stale or revoked grant-admin is refused for the same reasons as authorize()', () => {
  const change = addGrant({});
  assertDeny(authorizeGrantChange(principal('carol', { status: 'disabled' }), change, policy), REASONS.PRINCIPAL_DISABLED);
  assertDeny(authorizeGrantChange(principal('carol', { permissionVersion: 1 }), change, policy), REASONS.STALE_PERMISSION_VERSION);
  assertDeny(authorizeGrantChange(principal('carol', { session: 'revoked' }), change, policy), REASONS.SESSION_INACTIVE);
  assertDeny(authorizeGrantChange(principal('nobody'), change, policy), REASONS.UNKNOWN_PRINCIPAL);
});

test('U11h grant-admin cannot act through the ua application with authorize() on other apps', () => {
  // carol holds only ua.grants.write on ua:application/minecraft; that is not a minecraft permission.
  assertDeny(can(principal('carol'), STATUS), REASONS.NO_GRANT);
  assertDeny(can(principal('carol'), 'ua.grants.write', 'ua:application/atlas', 'ua'), REASONS.NO_GRANT);
});

test('U12a cross-application action → action_application_mismatch', () => {
  assertDeny(can(principal('alice'), 'atlas.settings.write'), REASONS.ACTION_APPLICATION_MISMATCH);
});

test('U12b a minecraft grant does not carry over to atlas → no_grant', () => {
  assertDeny(can(principal('alice'), 'atlas.site.read', 'atlas:site/main', 'atlas'), REASONS.NO_GRANT);
});

test('U13 principal kind other than user → principal_kind_unsupported', () => {
  assertDeny(can(principal('alice', { kind: 'service' })), REASONS.PRINCIPAL_KIND_UNSUPPORTED);
});

test('U14 extra Principal field → malformed_input, value not echoed', () => {
  const secretish = 'vi2s.not-a-real-token-but-must-not-leak';
  const d = can({ ...principal('alice'), sessionToken: secretish });
  assertDeny(d, REASONS.MALFORMED_INPUT);
  assert.equal(JSON.stringify(d).includes(secretish), false);
  assert.equal(d.principalId, null);
});

test('U15 prototype key names are plain strings: no exception, no ALLOW', () => {
  const alice = principal('alice');
  assertDeny(can(alice, START, MAIN, '__proto__'), REASONS.MALFORMED_INPUT);
  assertDeny(can(alice, 'constructor.server.start', 'constructor:server/main', 'constructor'), REASONS.UNKNOWN_APPLICATION);
  assertDeny(can(alice, START, 'minecraft:server/__proto__'), REASONS.NO_GRANT);
  assertDeny(can(alice, START, 'minecraft:server/constructor'), REASONS.NO_GRANT);
  assertDeny(can(alice, 'minecraft.server.constructor'), REASONS.UNKNOWN_ACTION);
  assertDeny(can(alice, 'minecraft.server.tostring'), REASONS.UNKNOWN_ACTION);
  assertDeny(can(JSON.parse(`{"__proto__":{"status":"active"},"kind":"user","id":"${ID.alice}","session":"active","permissionVersion":3}`)), REASONS.MALFORMED_INPUT);
  assertDeny(can(Object.assign(Object.create({ status: 'active' }), { kind: 'user', id: ID.alice, session: 'active', permissionVersion: 3 })), REASONS.MALFORMED_INPUT);
  assert.equal(Object.prototype.status, undefined);
  assert.equal({}.decision, undefined);
});

test('U16 accessors are refused without being called; a throwing Proxy → internal_error, never throw', () => {
  let called = 0;
  const withGetter = { ...principal('alice') };
  delete withGetter.status;
  Object.defineProperty(withGetter, 'status', { enumerable: true, get() { called++; return 'active'; } });
  assertDeny(can(withGetter), REASONS.MALFORMED_INPUT);
  assert.equal(called, 0);

  const thrower = new Proxy(principal('alice'), {
    ownKeys() { throw new Error('boom'); },
    getOwnPropertyDescriptor() { throw new Error('boom'); },
    get() { throw new Error('boom'); },
  });
  let d;
  assert.doesNotThrow(() => { d = can(thrower); });
  assertDeny(d, REASONS.INTERNAL_ERROR);
  assertDeny(authorizeGrantChange(thrower, addGrant({}), policy), REASONS.INTERNAL_ERROR);
  const throwingChange = new Proxy(addGrant({}), { ownKeys() { throw new Error('boom'); } });
  assertDeny(authorizeGrantChange(principal('carol'), throwingChange, policy), REASONS.INTERNAL_ERROR);

  const hidden = principal('alice');
  Object.defineProperty(hidden, 'permissionVersion', { enumerable: false, value: 3 });
  assertDeny(can(hidden), REASONS.MALFORMED_INPUT);
  assertDeny(can({ ...principal('alice'), [Symbol('x')]: 1 }), REASONS.MALFORMED_INPUT);
});

test('U17 wrong types in every argument → malformed_input', () => {
  const long = 'a'.repeat(300);
  const bad = [null, undefined, 0, 1, NaN, true, [], {}, () => {}, Symbol('s'), 10n, long, new String('minecraft')];
  for (const value of bad) {
    // authorize() directly: the can() helper's defaults would replace undefined.
    assertDeny(authorize(value, 'minecraft', MAIN, START, policy), REASONS.MALFORMED_INPUT);
    assertDeny(authorize(principal('alice'), value, MAIN, START, policy), REASONS.MALFORMED_INPUT);
    assertDeny(authorize(principal('alice'), 'minecraft', value, START, policy), REASONS.MALFORMED_INPUT);
    assertDeny(authorize(principal('alice'), 'minecraft', MAIN, value, policy), REASONS.MALFORMED_INPUT);
  }
  for (const permissionVersion of [-1, 1.5, '3', null, Number.MAX_SAFE_INTEGER + 1, Infinity]) {
    assertDeny(can(principal('alice', { permissionVersion })), REASONS.MALFORMED_INPUT);
  }
  for (const id of ['short', ID.alice + 'x', `${ID.alice.slice(0, 21)}*`, ` ${ID.alice.slice(1)}`]) {
    assertDeny(can(principal('alice', { id })), REASONS.MALFORMED_INPUT);
  }
  for (const status of ['Active', 'enabled', '', null]) assertDeny(can(principal('alice', { status })), REASONS.MALFORMED_INPUT);
  assertDeny(can(principal('alice'), `minecraft:server/${long}`), REASONS.MALFORMED_INPUT);
  assertDeny(can(new Map(Object.entries(principal('alice')))), REASONS.MALFORMED_INPUT);
});

test('U18 several faults at once: the first check in the fixed order decides', () => {
  const d = can(principal('alice', { status: 'disabled', permissionVersion: 99 }), 'minecraft.server.explode');
  assertDeny(d, REASONS.PRINCIPAL_DISABLED);
  assertDeny(can(principal('alice', { permissionVersion: 99 }), 'minecraft.server.explode'), REASONS.STALE_PERMISSION_VERSION);
  assertDeny(can(principal('nobody', { status: 'disabled' })), REASONS.UNKNOWN_PRINCIPAL);
});

// ---- Determinism and immutability. ----

const PRINCIPALS = ['alice', 'bob', 'carol', 'dave', 'erin', 'nobody'];
const APPS = ['minecraft', 'atlas', 'sandbox', 'ua', 'nope'];
const RESOURCES = [MAIN, 'minecraft:server/other', 'minecraft:backup/b1', 'atlas:site/main', 'sandbox:box/one', 'ua:application/minecraft'];
const ACTIONS = [STATUS, START, 'minecraft.backup.restore', 'atlas.site.read', 'atlas.settings.write', 'sandbox.box.open', 'ua.grants.write'];

function matrix(p) {
  const out = [];
  for (const name of PRINCIPALS) for (const app of APPS) for (const res of RESOURCES) for (const act of ACTIONS) {
    out.push(JSON.stringify(authorize(principal(name), app, res, act, p)));
  }
  return out;
}

function reversedKeys(value) {
  if (Array.isArray(value)) return value.map(reversedKeys);
  if (typeof value !== 'object' || value === null) return value;
  return Object.fromEntries(Object.entries(value).reverse().map(([k, v]) => [k, reversedKeys(v)]));
}

test('UA-1 determinism: same input, same Decision; key and grant order do not matter', () => {
  const first = matrix(policy);
  assert.deepEqual(matrix(policy), first);
  const shuffled = reversedKeys(clone());
  shuffled.grants.reverse();
  const other = compilePolicy(shuffled);
  assert.equal(other.ok, true);
  assert.deepEqual(matrix(other.policy), first);
});

test('UA-1 exhaustive matrix: ALLOW only for the explicitly granted tuples', () => {
  const allowed = new Set();
  for (const name of PRINCIPALS) for (const app of APPS) for (const res of RESOURCES) for (const act of ACTIONS) {
    const d = authorize(principal(name), app, res, act, policy);
    if (d.decision === 'ALLOW') allowed.add(`${name} ${app} ${res} ${act} ${d.matchedGrants.join(',')}`);
    else assert.deepEqual(d.matchedGrants, []);
  }
  assert.deepEqual([...allowed].sort(), [
    `alice minecraft ${MAIN} ${START} g-001`,
    `alice minecraft ${MAIN} ${STATUS} g-001`,
    `bob minecraft ${MAIN} ${STATUS} g-002`,
    'carol ua ua:application/minecraft ua.grants.write g-003',
    `erin minecraft ${MAIN} ${START} g-005`,
    `erin minecraft ${MAIN} ${STATUS} g-004,g-005`,
  ].sort());
});

test('UA-1 outputs are frozen and inputs are not mutated', () => {
  const alice = principal('alice');
  const before = JSON.stringify(alice);
  const d = can(alice);
  assert.equal(JSON.stringify(alice), before);
  assert.ok(Object.isFrozen(d) && Object.isFrozen(d.matchedGrants));
  assert.throws(() => d.matchedGrants.push('g-999'), TypeError);
  assert.ok(Object.isFrozen(compiled) && Object.isFrozen(policy));
  assert.deepEqual(Object.keys(policy), ['schema', 'policyVersion']);

  const change = addGrant({});
  const changeBefore = JSON.stringify(change);
  authorizeGrantChange(principal('carol'), change, policy);
  assert.equal(JSON.stringify(change), changeBefore);
  // An allowed change does not alter the compiled policy.
  assertDeny(can(principal('dave'), STATUS), REASONS.NO_GRANT);
});

test('UA-1 each compile yields an isolated handle', () => {
  const a = compilePolicy(clone());
  const b = compilePolicy(clone());
  assert.notEqual(a.policy, b.policy);
  assert.equal(can(principal('alice'), START, MAIN, 'minecraft', a.policy).decision, 'ALLOW');
  assert.equal(can(principal('alice'), START, MAIN, 'minecraft', b.policy).decision, 'ALLOW');
});

test('UA-1 immutable fixture: file bytes and parsed structure unchanged after the suite', () => {
  assert.ok(Object.isFrozen(fixture) && Object.isFrozen(fixture.grants[0]) && Object.isFrozen(fixture.applications.minecraft.roles.player));
  assert.deepEqual(fixture, fixtureSnapshot);
  assert.ok(fs.readFileSync(FIXTURE).equals(fixtureBytes));
});
