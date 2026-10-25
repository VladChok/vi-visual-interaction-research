// UA-1 — compilePolicy(): U9b malformed policies and U10 conflicting grants.
// Every case mutates a fresh copy of the base fixture, so each one differs
// from a valid policy by exactly the fault under test. A refused policy is
// refused whole: there is no handle, so nothing of it can be applied.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { authorize, compilePolicy, REASONS } from '../ua/authz/index.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const raw = fs.readFileSync(path.join(root, 'tests', 'fixtures', 'ua-authz', 'base.policy.json'), 'utf8');
const base = () => JSON.parse(raw);

const ALICE = 'fixtureAlice0000000000';
const DAVE = 'fixtureDave00000000000';

function refused(policy, expected) {
  const result = compilePolicy(policy);
  assert.equal(result.ok, false, `expected refusal with ${expected}`);
  assert.equal(result.reason, REASONS.MALFORMED_POLICY);
  assert.equal(result.policy, undefined);
  assert.ok(Object.isFrozen(result) && Object.isFrozen(result.problems));
  assert.ok(result.problems.includes(expected), `${expected} not in ${JSON.stringify(result.problems)}`);
  assert.deepEqual([...result.problems], [...new Set(result.problems)].sort());
  return result;
}

function mutate(fn) {
  const p = base();
  fn(p);
  return p;
}

const grant = (fields) => ({ grantId: 'g-900', principalId: DAVE, applicationId: 'minecraft', role: 'viewer', resourceId: 'minecraft:server/main', ...fields });

test('UA-1 base fixture compiles', () => {
  const result = compilePolicy(base());
  assert.equal(result.ok, true);
  assert.equal(result.policy.policyVersion, 7);
  assert.equal(result.policy.schema, 'ua.policy/1');
});

const MALFORMED = [
  ['wrong schema', (p) => { p.schema = 'ua.policy/2'; }, '$.schema: unsupported_schema'],
  ['policyVersion 0', (p) => { p.policyVersion = 0; }, '$.policyVersion: invalid_version'],
  ['policyVersion not an integer', (p) => { p.policyVersion = '7'; }, '$.policyVersion: invalid_version'],
  ['unknown root field', (p) => { p.defaults = { allow: true }; }, '$.defaults: unknown_field'],
  ['missing root field', (p) => { delete p.grants; }, '$.grants: missing_field'],
  ['unknown application field', (p) => { p.applications.minecraft.inherits = 'atlas'; }, '$.applications.minecraft.inherits: unknown_field'],
  ['enabled not boolean', (p) => { p.applications.minecraft.enabled = 'true'; }, '$.applications.minecraft.enabled: invalid_type'],
  ['wildcard application id', (p) => { p.applications['*'] = p.applications.atlas; }, '$.applications.<key>: invalid_id'],
  ['application ua declared', (p) => { p.applications.ua = p.applications.atlas; }, '$.applications.ua: reserved_application'],
  ['empty resource types', (p) => { p.applications.atlas.resourceTypes = []; }, '$.applications.atlas.resourceTypes: empty'],
  ['duplicate resource type', (p) => { p.applications.minecraft.resourceTypes.push('server'); }, '$.applications.minecraft.resourceTypes[2]: duplicate'],
  ['wildcard resource type', (p) => { p.applications.minecraft.resourceTypes.push('*'); }, '$.applications.minecraft.resourceTypes[2]: invalid_id'],
  ['empty actions', (p) => { p.applications.atlas.actions = {}; p.applications.atlas.roles = {}; }, '$.applications.atlas.actions: empty'],
  ['wildcard action', (p) => { p.applications.minecraft.actions['minecraft.server.*'] = { resourceType: 'server' }; }, '$.applications.minecraft.actions.<key>: invalid_id'],
  ['action of another prefix', (p) => { p.applications.minecraft.actions['atlas.site.read'] = { resourceType: 'server' }; }, '$.applications.minecraft.actions.atlas.site.read: action_scope'],
  ['action on undeclared resource type', (p) => { p.applications.minecraft.actions['minecraft.world.load'] = { resourceType: 'world' }; }, '$.applications.minecraft.actions.minecraft.world.load.resourceType: unknown_resource_type'],
  ['unknown action field', (p) => { p.applications.minecraft.actions['minecraft.server.start'].public = true; }, '$.applications.minecraft.actions.minecraft.server.start.public: unknown_field'],
  ['empty role', (p) => { p.applications.minecraft.roles.nobody = []; }, '$.applications.minecraft.roles.nobody: empty_role'],
  ['wildcard in role', (p) => { p.applications.minecraft.roles.player.push('minecraft.*.*'); }, '$.applications.minecraft.roles.player[2]: invalid_id'],
  ['role lists another app action', (p) => { p.applications.minecraft.roles.player.push('atlas.site.read'); }, '$.applications.minecraft.roles.player[2]: role_scope'],
  ['role lists undeclared action', (p) => { p.applications.minecraft.roles.player.push('minecraft.server.explode'); }, '$.applications.minecraft.roles.player[2]: unknown_action'],
  ['role lists an action twice', (p) => { p.applications.minecraft.roles.viewer.push('minecraft.server.status'); }, '$.applications.minecraft.roles.viewer[1]: duplicate'],
  ['role inherits another role', (p) => { p.applications.minecraft.roles.admin = { inherits: 'player' }; }, '$.applications.minecraft.roles.admin: not_array'],
  ['role wildcard id', (p) => { p.applications.minecraft.roles['*'] = ['minecraft.server.status']; }, '$.applications.minecraft.roles.<key>: invalid_id'],
  ['principal id malformed', (p) => { p.principals.short = { permissionVersion: 0 }; }, '$.principals.short: invalid_id'],
  ['principal version negative', (p) => { p.principals[DAVE].permissionVersion = -1; }, `$.principals.${DAVE}.permissionVersion: invalid_version`],
  ['unknown principal field', (p) => { p.principals[DAVE].role = 'admin'; }, `$.principals.${DAVE}.role: unknown_field`],
  ['grants not an array', (p) => { p.grants = {}; }, '$.grants: not_array'],
  ['wildcard grant resource', (p) => { p.grants.push(grant({ resourceId: 'minecraft:server/*' })); }, '$.grants[6].resourceId: invalid_id'],
  ['wildcard grant role', (p) => { p.grants.push(grant({ role: '*' })); }, '$.grants[6].role: invalid_id'],
  ['grant with effect deny', (p) => { p.grants.push(grant({ effect: 'deny' })); }, '$.grants[6].effect: unknown_field'],
  ['grant with condition', (p) => { p.grants.push(grant({ when: 'always' })); }, '$.grants[6].when: unknown_field'],
  ['grant missing field', (p) => { const g = grant({}); delete g.role; p.grants.push(g); }, '$.grants[6].role: missing_field'],
  ['too many applications', (p) => { for (let i = 0; i < 33; i++) p.applications[`app-${i}`] = p.applications.atlas; }, '$.applications: too_many'],
  ['too many grants', (p) => { p.grants = Array.from({ length: 10001 }, (_, i) => grant({ grantId: `g-${i}` })); }, '$.grants: too_many'],
  ['not an object', (p) => { p.applications = []; }, '$.applications: not_object'],
];

for (const [name, fn, expected] of MALFORMED) {
  test(`U9b malformed policy: ${name} → ${expected}`, () => {
    refused(mutate(fn), expected);
  });
}

const CONFLICTS = [
  ['same grantId twice', (p) => { p.grants.push(grant({ grantId: 'g-001' })); }, '$.grants[6].grantId: duplicate_grant_id'],
  ['same tuple twice', (p) => { p.grants.push(grant({ grantId: 'g-901', principalId: ALICE, role: 'player' })); }, '$.grants[6]: duplicate_grant'],
  ['applicationId differs from resourceId prefix', (p) => { p.grants.push(grant({ resourceId: 'atlas:site/main' })); }, '$.grants[6].resourceId: resource_scope'],
  ['role of another application', (p) => { p.grants.push(grant({ role: 'reader' })); }, '$.grants[6].role: unknown_role'],
  ['recipient outside principals', (p) => { p.grants.push(grant({ principalId: 'fixtureNobody000000000' })); }, '$.grants[6].principalId: unknown_principal'],
  ['undeclared application', (p) => { p.grants.push(grant({ applicationId: 'nope', resourceId: 'nope:server/main' })); }, '$.grants[6].applicationId: unknown_application'],
  ['undeclared resource type', (p) => { p.grants.push(grant({ resourceId: 'minecraft:world/main' })); }, '$.grants[6].resourceId: unknown_resource_type'],
  ['ua grant on ua itself', (p) => { p.grants.push(grant({ applicationId: 'ua', role: 'grant-admin', resourceId: 'ua:application/ua' })); }, '$.grants[6].resourceId: resource_scope'],
  ['ua grant on an undeclared application', (p) => { p.grants.push(grant({ applicationId: 'ua', role: 'grant-admin', resourceId: 'ua:application/nope' })); }, '$.grants[6].resourceId: resource_scope'],
];

for (const [name, fn, expected] of CONFLICTS) {
  test(`U10 conflicting grants: ${name} → ${expected}`, () => {
    refused(mutate(fn), expected);
  });
}

test('UA-1 several faults are all reported, sorted, and nothing is applied', () => {
  const p = mutate((q) => {
    q.policyVersion = 0;
    q.grants.push(grant({ grantId: 'g-001' }));
    q.applications.minecraft.roles.viewer.push('minecraft.server.start');
  });
  const result = compilePolicy(p);
  assert.equal(result.ok, false);
  assert.ok(result.problems.includes('$.policyVersion: invalid_version'));
  assert.ok(result.problems.includes('$.grants[6].grantId: duplicate_grant_id'));
  assert.equal(result.policy, undefined);
  // The valid-looking part of a refused policy grants nothing: there is no handle.
  assert.equal(authorize({ kind: 'user', id: ALICE, status: 'active', session: 'active', permissionVersion: 3 },
    'minecraft', 'minecraft:server/main', 'minecraft.server.start', result).reason, REASONS.MALFORMED_POLICY);
});

test('UA-1 problems never contain field values', () => {
  const secret = 'vi2s.planted-secret-value-should-not-appear';
  const p = mutate((q) => {
    q.schema = secret;
    q.applications.atlas.enabled = secret;
    q.applications.minecraft.roles.viewer.push(secret);
    q.grants.push(grant({ resourceId: secret, grantId: secret }));
    q.principals[DAVE].note = secret;
  });
  const result = refused(p, '$.schema: unsupported_schema');
  assert.equal(JSON.stringify(result).includes('planted-secret'), false);
});

test('UA-1 accessors in a policy are refused and never called', () => {
  let called = 0;
  const p = base();
  Object.defineProperty(p.applications.minecraft, 'enabled', { enumerable: true, get() { called++; return true; } });
  refused(p, '$.applications.minecraft: accessor_property');
  const q = base();
  Object.defineProperty(q.grants, '0', { enumerable: true, get() { called++; return grant({}); } });
  refused(q, '$.grants: accessor_property');
  assert.equal(called, 0);
});

test('UA-1 non-plain containers are refused: Map, class instance, sparse or decorated array', () => {
  const asMap = mutate((p) => { p.principals = new Map(Object.entries(p.principals)); });
  refused(asMap, '$.principals: not_plain_object');
  class Apps {}
  const asClass = mutate((p) => { p.applications = Object.assign(new Apps(), p.applications); });
  refused(asClass, '$.applications: not_plain_object');
  const sparse = mutate((p) => { p.grants.length = 8; });
  refused(sparse, '$.grants: sparse_or_extra');
  const decorated = mutate((p) => { p.grants.extra = 1; });
  refused(decorated, '$.grants: sparse_or_extra');
  const symbol = mutate((p) => { p[Symbol('x')] = 1; });
  refused(symbol, '$: symbol_key');
  refused(null, '$: not_object');
  refused('{"schema":"ua.policy/1"}', '$: not_object');
  refused([], '$: not_object');
});

test('UA-1 a throwing Proxy inside a policy → refusal with $: internal_error, never a throw', () => {
  const p = base();
  p.applications = new Proxy(p.applications, { ownKeys() { throw new Error('boom'); } });
  let result;
  assert.doesNotThrow(() => { result = compilePolicy(p); });
  assert.deepEqual([...result.problems], ['$: internal_error']);
});

test('UA-1 prototype key names in a policy do not pollute Object.prototype', () => {
  const p = JSON.parse(raw.replace('"minecraft": {', '"__proto__": { "polluted": true }, "constructor": { "enabled": true }, "minecraft": {'));
  const result = compilePolicy(p);
  assert.equal(result.ok, false);
  assert.ok(result.problems.includes('$.applications.__proto__: invalid_id'));
  assert.equal(Object.prototype.polluted, undefined);
  assert.equal({}.enabled, undefined);
  // A role or resource local id named like a prototype member is just a string.
  const q = mutate((x) => {
    x.applications.minecraft.roles.constructor = ['minecraft.server.status'];
    x.grants.push(grant({ role: 'constructor', resourceId: 'minecraft:server/__proto__' }));
  });
  const ok = compilePolicy(q);
  assert.equal(ok.ok, true);
  const dave = { kind: 'user', id: DAVE, status: 'active', session: 'active', permissionVersion: 0 };
  assert.equal(authorize(dave, 'minecraft', 'minecraft:server/__proto__', 'minecraft.server.status', ok.policy).decision, 'ALLOW');
  assert.equal(authorize(dave, 'minecraft', 'minecraft:server/main', 'minecraft.server.status', ok.policy).reason, REASONS.NO_GRANT);
  assert.equal(authorize(dave, 'minecraft', 'minecraft:server/__proto__', 'minecraft.server.start', ok.policy).reason, REASONS.NO_GRANT);
});

test('UA-1 compilePolicy does not mutate its input', () => {
  const p = base();
  const before = JSON.stringify(p);
  compilePolicy(p);
  compilePolicy(mutate((q) => { q.schema = 'x'; }));
  assert.equal(JSON.stringify(p), before);
});
