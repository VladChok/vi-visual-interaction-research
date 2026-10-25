// UA-1-R1 — UA1-F01: a compiled policy cannot be changed after compile,
// not even by code that imports the internal helpers directly. Up to
// 8e19a4a, policyState() returned the live Maps and Sets of the compiled
// state; Object.freeze on the surrounding objects did not stop set()/add(),
// so `policyState(p).applications.get('minecraft').roles.get('viewer')
// .add('minecraft.server.start')` let bob start the server without a
// recompile. Every collection is now a frozen read-only view.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { authorize, authorizeGrantChange, compilePolicy, REASONS } from '../ua/authz/index.mjs';
import { policyState } from '../ua/authz/policy.mjs';
import { evaluate } from '../ua/authz/authorize.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const raw = fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-authz', 'base.policy.json'), 'utf8');

const BOB = { kind: 'user', id: 'fixtureBob000000000000', status: 'active', session: 'active', permissionVersion: 1 };
const DAVE = { kind: 'user', id: 'fixtureDave00000000000', status: 'active', session: 'active', permissionVersion: 0 };
const CAROL = { kind: 'user', id: 'fixtureCarol0000000000', status: 'active', session: 'active', permissionVersion: 2 };
const MAIN = 'minecraft:server/main';
const STATUS = 'minecraft.server.status';
const START = 'minecraft.server.start';

const PRINCIPALS = ['fixtureAlice0000000000', 'fixtureBob000000000000', 'fixtureCarol0000000000', 'fixtureDave00000000000', 'fixtureErin00000000000', 'fixtureNobody000000000'];
const VERSIONS = [3, 1, 2, 0, 5, 0];
const APPS = ['minecraft', 'atlas', 'sandbox', 'ua'];
const RESOURCES = [MAIN, 'minecraft:server/other', 'atlas:site/main', 'sandbox:box/one', 'ua:application/minecraft', 'ua:application/atlas'];
const ACTIONS = [STATUS, START, 'minecraft.backup.restore', 'atlas.site.read', 'atlas.settings.write', 'sandbox.box.open', 'ua.grants.write'];

function matrix(policy) {
  const out = [];
  PRINCIPALS.forEach((id, i) => {
    const who = { kind: 'user', id, status: 'active', session: 'active', permissionVersion: VERSIONS[i] };
    for (const app of APPS) for (const res of RESOURCES) for (const act of ACTIONS) out.push(JSON.stringify(authorize(who, app, res, act, policy)));
  });
  return out;
}

function fresh() {
  const input = JSON.parse(raw);
  const { ok, policy } = compilePolicy(input);
  assert.equal(ok, true);
  return { input, policy, state: policyState(policy) };
}

// Every collection reachable from a compiled state, with a label.
function collections(state) {
  const out = [
    ['applications', state.applications],
    ['principals', state.principals],
    ['grantsById', state.grantsById],
    ['grantsByPrincipal', state.grantsByPrincipal],
  ];
  for (const appId of APPS) {
    const app = state.applications.get(appId);
    out.push([`${appId}.resourceTypes`, app.resourceTypes], [`${appId}.actions`, app.actions], [`${appId}.roles`, app.roles]);
  }
  for (const [appId, roleId] of [['minecraft', 'viewer'], ['minecraft', 'player'], ['atlas', 'reader'], ['sandbox', 'opener'], ['ua', 'grant-admin']]) {
    out.push([`${appId}.roles.${roleId}`, state.applications.get(appId).roles.get(roleId)]);
  }
  return out;
}

const MUTATORS = ['set', 'add', 'delete', 'clear'];

test('UA1-F01 negative regression: Object.freeze alone does not protect a Map or Set (the pre-R1 state shape)', () => {
  // The state shape policyState() returned up to 8e19a4a: frozen objects around live collections.
  const legacy = Object.freeze({ roles: new Map([['viewer', new Set([STATUS])]]) });
  assert.ok(Object.isFrozen(legacy));
  legacy.roles.get('viewer').add(START);
  legacy.roles.set('admin', new Set([START]));
  assert.ok(legacy.roles.get('viewer').has(START), 'freeze did not stop Set.add');
  assert.ok(legacy.roles.has('admin'), 'freeze did not stop Map.set');
});

test('UA1-F01 the original attack is refused and bob still cannot start the server', () => {
  const { policy, state } = fresh();
  assert.equal(authorize(BOB, 'minecraft', MAIN, START, policy).reason, REASONS.NO_GRANT);
  const viewer = state.applications.get('minecraft').roles.get('viewer');
  assert.equal(viewer.add, undefined);
  assert.throws(() => viewer.add(START), TypeError);
  assert.throws(() => Set.prototype.add.call(viewer, START), TypeError);
  assert.equal(viewer.has(START), false);
  const d = authorize(BOB, 'minecraft', MAIN, START, policy);
  assert.equal(d.decision, 'DENY');
  assert.equal(d.reason, REASONS.NO_GRANT);
});

test('UA1-F01 every collection in the compiled state is a frozen read-only view', () => {
  const { state } = fresh();
  assert.ok(Object.isFrozen(state));
  for (const [label, view] of collections(state)) {
    assert.ok(Object.isFrozen(view), label);
    assert.equal(view instanceof Map || view instanceof Set, false, label);
    const keys = Object.keys(view).sort();
    assert.ok(JSON.stringify(keys) === '["get","has","size"]' || JSON.stringify(keys) === '["has","size"]', `${label}: ${keys}`);
    for (const name of MUTATORS) {
      assert.equal(view[name], undefined, `${label}.${name}`);
      assert.throws(() => view[name]('x', 'y'), TypeError, `${label}.${name}()`);
    }
    assert.throws(() => Map.prototype.set.call(view, 'x', 'y'), TypeError, label);
    assert.throws(() => Map.prototype.delete.call(view, 'x'), TypeError, label);
    assert.throws(() => Set.prototype.add.call(view, 'x'), TypeError, label);
    assert.throws(() => { view.has = () => true; }, TypeError, label);
    assert.throws(() => { view.get = () => 'x'; }, TypeError, label);
    assert.throws(() => Object.defineProperty(view, 'set', { value: () => {} }), TypeError, label);
    assert.throws(() => Object.setPrototypeOf(view, Map.prototype), TypeError, label);
  }
});

test('UA1-F01 roles, grants, principals and applications cannot be changed after compile', () => {
  const { policy, state } = fresh();
  const before = matrix(policy);
  const minecraft = state.applications.get('minecraft');
  const attempts = [
    () => { minecraft.enabled = false; },
    () => { state.applications.get('sandbox').enabled = true; },
    () => { minecraft.roles = { has: () => true, get: () => ({ has: () => true }) }; },
    () => { state.principals = { has: () => true, get: () => 0 }; },
    () => { state.policyVersion = 8; },
    () => state.grantsByPrincipal.get(BOB.id).push(Object.freeze({ grantId: 'g-999', principalId: BOB.id, applicationId: 'minecraft', role: 'player', resourceId: MAIN })),
    () => { state.grantsByPrincipal.get(BOB.id)[0] = { grantId: 'g-998', principalId: BOB.id, applicationId: 'minecraft', role: 'player', resourceId: MAIN }; },
    () => { state.grantsById.get('g-002').role = 'player'; },
    () => { state.grantsById.get('g-002').resourceId = 'minecraft:server/other'; },
    () => { delete state.grantsById.get('g-002').role; },
    () => state.principals.set(DAVE.id, 99),
    () => minecraft.actions.set('minecraft.server.explode', 'server'),
    () => minecraft.resourceTypes.add('world'),
    () => minecraft.roles.set('admin', minecraft.roles.get('player')),
  ];
  for (const attempt of attempts) assert.throws(attempt, TypeError);
  assert.deepEqual(matrix(policy), before);
  assert.equal(authorize(BOB, 'minecraft', MAIN, START, policy).reason, REASONS.NO_GRANT);
  assert.equal(authorize(DAVE, 'minecraft', MAIN, STATUS, policy).reason, REASONS.NO_GRANT);
  // sandbox stays disabled: the attempt to enable it above did not apply.
  assert.equal(authorize(DAVE, 'sandbox', 'sandbox:box/one', 'sandbox.box.open', policy).reason, REASONS.APPLICATION_DISABLED);
});

test('UA1-F01 changing the raw policy object after compile grants nothing', () => {
  const { input, policy } = fresh();
  const before = matrix(policy);
  input.applications.minecraft.roles.viewer.push(START);
  input.applications.sandbox.enabled = true;
  input.grants.push({ grantId: 'g-900', principalId: DAVE.id, applicationId: 'minecraft', role: 'player', resourceId: MAIN });
  input.principals[BOB.id].permissionVersion = 9;
  assert.deepEqual(matrix(policy), before);
  assert.equal(authorize(BOB, 'minecraft', MAIN, START, policy).reason, REASONS.NO_GRANT);
  assert.equal(authorize(DAVE, 'minecraft', MAIN, STATUS, policy).reason, REASONS.NO_GRANT);
});

test('UA1-F01 existing grant decisions stay stable across compiles and attacks', () => {
  const a = fresh();
  const b = fresh();
  const expected = matrix(a.policy);
  for (const [, view] of collections(a.state)) {
    for (const name of MUTATORS) assert.throws(() => view[name](START), TypeError);
  }
  assert.deepEqual(matrix(a.policy), expected);
  assert.deepEqual(matrix(b.policy), expected);
  const p1 = authorize({ ...BOB, id: 'fixtureAlice0000000000', permissionVersion: 3 }, 'minecraft', MAIN, START, a.policy);
  assert.equal(p1.decision, 'ALLOW');
  assert.deepEqual([...p1.matchedGrants], ['g-001']);
  assert.equal(authorize(BOB, 'minecraft', MAIN, STATUS, a.policy).decision, 'ALLOW');
  assert.equal(authorizeGrantChange(CAROL, { op: 'add', grant: { grantId: 'g-100', principalId: DAVE.id, applicationId: 'minecraft', role: 'viewer', resourceId: MAIN } }, a.policy).decision, 'ALLOW');
});

test('UA1-F01 a state object or a view is not a policy handle: DENY, never a throw', () => {
  const { policy, state } = fresh();
  const handles = [state, state.applications, { ...policy }, Object.create(policy), JSON.parse(JSON.stringify(policy))];
  for (const handle of handles) {
    assert.equal(policyState(handle), null);
    let d;
    assert.doesNotThrow(() => { d = authorize(BOB, 'minecraft', MAIN, STATUS, handle); });
    assert.equal(d.decision, 'DENY');
    assert.equal(d.reason, REASONS.MALFORMED_POLICY);
    assert.equal(evaluate(BOB, 'minecraft', MAIN, STATUS, handle).reason, REASONS.MALFORMED_POLICY);
    assert.equal(authorizeGrantChange(CAROL, { op: 'remove', applicationId: 'minecraft', grantId: 'g-002' }, handle).reason, REASONS.MALFORMED_POLICY);
  }
});

test('UA1-F01 inputs stay unchanged: raw policy, principals and changes', () => {
  const input = JSON.parse(raw);
  const snapshot = JSON.stringify(input);
  const { policy } = compilePolicy(input);
  const bob = { ...BOB };
  const change = { op: 'remove', applicationId: 'minecraft', grantId: 'g-002' };
  const bobBefore = JSON.stringify(bob);
  const changeBefore = JSON.stringify(change);
  authorize(bob, 'minecraft', MAIN, START, policy);
  authorizeGrantChange(CAROL, change, policy);
  assert.equal(JSON.stringify(input), snapshot);
  assert.equal(JSON.stringify(bob), bobBefore);
  assert.equal(JSON.stringify(change), changeBefore);
});
