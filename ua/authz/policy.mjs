// compilePolicy(raw): validates a `ua.policy/1` document as a whole and
// returns either a usable CompiledPolicy or a complete refusal. A policy with
// any problem is never partially applied.
//
// The returned policy is an opaque frozen handle. Its evaluated state lives
// in a module-private WeakMap, so a look-alike object is not a policy.
// policyState() is exported for authorize.mjs and grants.mjs, so anything
// that imports it reaches that state too. Object.freeze does not stop a
// Map's set() or a Set's add(), so every collection in the state is a frozen
// read-only view over a Map or Set that only this module holds. The views
// are built once per compile; evaluation copies nothing.

import {
  UA_APPLICATION,
  UA_GRANTS_WRITE,
  UA_GRANT_ADMIN_ROLE,
  UA_RESOURCE_TYPE,
  isApplicationId,
  isGrantId,
  isPrincipalId,
  isResourceType,
  isRoleId,
  isVersion,
  parseActionId,
  parseResourceId,
  plainArray,
  plainEntries,
} from './contracts.mjs';
import { REASONS } from './reasons.mjs';

export const POLICY_SCHEMA = 'ua.policy/1';

export const LIMITS = Object.freeze({
  applications: 32,
  resourceTypes: 32,
  actions: 256,
  roles: 64,
  roleActions: 256,
  principals: 1024,
  grants: 10000,
});

const ROOT_KEYS = Object.freeze(['schema', 'policyVersion', 'applications', 'principals', 'grants']);
const APPLICATION_KEYS = Object.freeze(['enabled', 'resourceTypes', 'actions', 'roles']);
const ACTION_KEYS = Object.freeze(['resourceType']);
const PRINCIPAL_KEYS = Object.freeze(['permissionVersion']);
export const GRANT_KEYS = Object.freeze(['grantId', 'principalId', 'applicationId', 'role', 'resourceId']);

const compiled = new WeakMap();

export function compilePolicy(raw) {
  const problems = [];
  let state = null;
  try {
    state = compile(raw, problems);
  } catch {
    problems.push('$: internal_error');
  }
  if (problems.length > 0 || state === null) {
    return Object.freeze({
      ok: false,
      reason: REASONS.MALFORMED_POLICY,
      problems: Object.freeze([...new Set(problems)].sort()),
    });
  }
  const policy = Object.freeze({ schema: POLICY_SCHEMA, policyVersion: state.policyVersion });
  compiled.set(policy, state);
  return Object.freeze({ ok: true, policy });
}

// Read-only views. The underlying Map or Set is reachable only through the
// closures, and a view has no method that changes it.
function mapView(map) {
  return Object.freeze({
    has: (key) => map.has(key),
    get: (key) => map.get(key),
    size: map.size,
  });
}

function setView(set) {
  return Object.freeze({
    has: (key) => set.has(key),
    size: set.size,
  });
}

function applicationView(enabled, resourceTypes, actions, roles) {
  const roleViews = new Map();
  for (const [roleId, granted] of roles) roleViews.set(roleId, setView(granted));
  return Object.freeze({
    enabled,
    resourceTypes: setView(resourceTypes),
    actions: mapView(actions),
    roles: mapView(roleViews),
  });
}

// The evaluated state behind a handle from compilePolicy(), or null. Every
// collection in it is a read-only view; grants and grant lists are frozen.
export function policyState(policy) {
  if (typeof policy !== 'object' || policy === null) return null;
  return compiled.get(policy) ?? null;
}

// Paths in problems name structure only. A key that does not look like an
// identifier is shown as <key>, and no field value is ever included.
function keyLabel(key) {
  return /^[A-Za-z0-9_.-]{1,80}$/.test(key) ? key : '<key>';
}

// Exactly `keys` on a plain object. Records each problem; returns a
// null-prototype record or null.
function fields(value, path, keys, problems) {
  const { entries, problem } = plainEntries(value, keys.length + 16);
  if (problem) {
    problems.push(`${path}: ${problem}`);
    return null;
  }
  let ok = true;
  for (const key of entries.keys()) {
    if (!keys.includes(key)) {
      problems.push(`${path}.${keyLabel(key)}: unknown_field`);
      ok = false;
    }
  }
  const out = Object.create(null);
  for (const key of keys) {
    if (!entries.has(key)) {
      problems.push(`${path}.${key}: missing_field`);
      ok = false;
    } else {
      out[key] = entries.get(key);
    }
  }
  return ok ? out : null;
}

function compile(raw, problems) {
  const root = fields(raw, '$', ROOT_KEYS, problems);
  if (root === null) return null;
  if (root.schema !== POLICY_SCHEMA) problems.push('$.schema: unsupported_schema');
  if (!isVersion(root.policyVersion) || root.policyVersion < 1) problems.push('$.policyVersion: invalid_version');

  const applications = compileApplications(root.applications, problems);
  const principals = compilePrincipals(root.principals, problems);
  const grants = compileGrants(root.grants, applications, principals, problems);
  if (problems.length > 0) return null;

  return Object.freeze({
    policyVersion: root.policyVersion,
    applications: mapView(applications),
    principals: mapView(principals),
    grantsById: mapView(grants.byId),
    grantsByPrincipal: mapView(grants.byPrincipal),
  });
}

function compileApplications(value, problems) {
  const out = new Map();
  const { entries, problem } = plainEntries(value, LIMITS.applications);
  if (problem) {
    problems.push(`$.applications: ${problem}`);
    return out;
  }
  let actionCount = 0;
  for (const [appId, definition] of entries) {
    const path = `$.applications.${keyLabel(appId)}`;
    if (!isApplicationId(appId)) {
      problems.push(`${path}: invalid_id`);
      continue;
    }
    if (appId === UA_APPLICATION) {
      problems.push(`${path}: reserved_application`);
      continue;
    }
    const app = fields(definition, path, APPLICATION_KEYS, problems);
    if (app === null) continue;
    if (typeof app.enabled !== 'boolean') problems.push(`${path}.enabled: invalid_type`);

    const resourceTypes = compileResourceTypes(app.resourceTypes, `${path}.resourceTypes`, problems);
    const actions = compileActions(app.actions, appId, resourceTypes, `${path}.actions`, problems);
    actionCount += actions.size;
    const roles = compileRoles(app.roles, appId, actions, `${path}.roles`, problems);
    out.set(appId, applicationView(app.enabled === true, resourceTypes, actions, roles));
  }
  if (actionCount > LIMITS.actions) problems.push('$.applications: too_many_actions');

  // The built-in application that guards grant changes. It cannot be
  // described, extended or replaced by a policy document.
  out.set(UA_APPLICATION, applicationView(
    true,
    new Set([UA_RESOURCE_TYPE]),
    new Map([[UA_GRANTS_WRITE, UA_RESOURCE_TYPE]]),
    new Map([[UA_GRANT_ADMIN_ROLE, new Set([UA_GRANTS_WRITE])]]),
  ));
  return out;
}

function compileResourceTypes(value, path, problems) {
  const out = new Set();
  const { items, problem } = plainArray(value, LIMITS.resourceTypes);
  if (problem) {
    problems.push(`${path}: ${problem}`);
    return out;
  }
  if (items.length === 0) problems.push(`${path}: empty`);
  items.forEach((type, i) => {
    if (!isResourceType(type)) problems.push(`${path}[${i}]: invalid_id`);
    else if (out.has(type)) problems.push(`${path}[${i}]: duplicate`);
    else out.add(type);
  });
  return out;
}

// actionId → resourceType.
function compileActions(value, appId, resourceTypes, path, problems) {
  const out = new Map();
  const { entries, problem } = plainEntries(value, LIMITS.actions);
  if (problem) {
    problems.push(`${path}: ${problem}`);
    return out;
  }
  if (entries.size === 0) problems.push(`${path}: empty`);
  for (const [actionId, definition] of entries) {
    const actionPath = `${path}.${keyLabel(actionId)}`;
    const parsed = parseActionId(actionId);
    if (parsed === null) {
      problems.push(`${actionPath}: invalid_id`);
      continue;
    }
    if (parsed.applicationId !== appId) {
      problems.push(`${actionPath}: action_scope`);
      continue;
    }
    const action = fields(definition, actionPath, ACTION_KEYS, problems);
    if (action === null) continue;
    if (!isResourceType(action.resourceType) || !resourceTypes.has(action.resourceType)) {
      problems.push(`${actionPath}.resourceType: unknown_resource_type`);
      continue;
    }
    out.set(actionId, action.resourceType);
  }
  return out;
}

// roleId → Set(actionId). A role lists its actions explicitly; nothing is
// inherited from another role or expanded from a pattern.
function compileRoles(value, appId, actions, path, problems) {
  const out = new Map();
  const { entries, problem } = plainEntries(value, LIMITS.roles);
  if (problem) {
    problems.push(`${path}: ${problem}`);
    return out;
  }
  for (const [roleId, list] of entries) {
    const rolePath = `${path}.${keyLabel(roleId)}`;
    if (!isRoleId(roleId)) {
      problems.push(`${rolePath}: invalid_id`);
      continue;
    }
    const { items, problem: listProblem } = plainArray(list, LIMITS.roleActions);
    if (listProblem) {
      problems.push(`${rolePath}: ${listProblem}`);
      continue;
    }
    if (items.length === 0) problems.push(`${rolePath}: empty_role`);
    const granted = new Set();
    items.forEach((actionId, i) => {
      const parsed = parseActionId(actionId);
      if (parsed === null) problems.push(`${rolePath}[${i}]: invalid_id`);
      else if (parsed.applicationId !== appId) problems.push(`${rolePath}[${i}]: role_scope`);
      else if (!actions.has(actionId)) problems.push(`${rolePath}[${i}]: unknown_action`);
      else if (granted.has(actionId)) problems.push(`${rolePath}[${i}]: duplicate`);
      else granted.add(actionId);
    });
    out.set(roleId, granted);
  }
  return out;
}

// principalId → permissionVersion.
function compilePrincipals(value, problems) {
  const out = new Map();
  const { entries, problem } = plainEntries(value, LIMITS.principals);
  if (problem) {
    problems.push(`$.principals: ${problem}`);
    return out;
  }
  for (const [id, definition] of entries) {
    const path = `$.principals.${keyLabel(id)}`;
    if (!isPrincipalId(id)) {
      problems.push(`${path}: invalid_id`);
      continue;
    }
    const principal = fields(definition, path, PRINCIPAL_KEYS, problems);
    if (principal === null) continue;
    if (!isVersion(principal.permissionVersion)) {
      problems.push(`${path}.permissionVersion: invalid_version`);
      continue;
    }
    out.set(id, principal.permissionVersion);
  }
  return out;
}

export function grantTuple(grant) {
  return [grant.principalId, grant.applicationId, grant.role, grant.resourceId].join('\n');
}

// A grant names one principal, one application, one role of that
// application and one exact resource of that application. Grants are
// allow-only: there is no effect, condition or pattern field.
function compileGrants(value, applications, principals, problems) {
  const byId = new Map();
  const byPrincipal = new Map();
  const tuples = new Set();
  const { items, problem } = plainArray(value, LIMITS.grants);
  if (problem) {
    problems.push(`$.grants: ${problem}`);
    return { byId, byPrincipal };
  }
  items.forEach((item, i) => {
    const path = `$.grants[${i}]`;
    const g = fields(item, path, GRANT_KEYS, problems);
    if (g === null) return;
    let ok = true;
    const bad = (field, code) => {
      problems.push(`${path}.${field}: ${code}`);
      ok = false;
    };

    if (!isGrantId(g.grantId)) bad('grantId', 'invalid_id');
    else if (byId.has(g.grantId)) bad('grantId', 'duplicate_grant_id');

    if (!isPrincipalId(g.principalId)) bad('principalId', 'invalid_id');
    else if (!principals.has(g.principalId)) bad('principalId', 'unknown_principal');

    const app = isApplicationId(g.applicationId) ? applications.get(g.applicationId) : undefined;
    if (!isApplicationId(g.applicationId)) bad('applicationId', 'invalid_id');
    else if (app === undefined) bad('applicationId', 'unknown_application');

    const resource = parseResourceId(g.resourceId);
    if (resource === null) bad('resourceId', 'invalid_id');
    else if (app !== undefined) {
      if (resource.applicationId !== g.applicationId) bad('resourceId', 'resource_scope');
      else if (!app.resourceTypes.has(resource.type)) bad('resourceId', 'unknown_resource_type');
      else if (g.applicationId === UA_APPLICATION
        && (resource.localId === UA_APPLICATION || !applications.has(resource.localId))) bad('resourceId', 'resource_scope');
    }

    if (!isRoleId(g.role)) bad('role', 'invalid_id');
    else if (app !== undefined && !app.roles.has(g.role)) bad('role', 'unknown_role');

    if (!ok) return;
    const tuple = grantTuple(g);
    if (tuples.has(tuple)) {
      problems.push(`${path}: duplicate_grant`);
      return;
    }
    tuples.add(tuple);
    const grant = Object.freeze({
      grantId: g.grantId,
      principalId: g.principalId,
      applicationId: g.applicationId,
      role: g.role,
      resourceId: g.resourceId,
    });
    byId.set(grant.grantId, grant);
    if (!byPrincipal.has(grant.principalId)) byPrincipal.set(grant.principalId, []);
    byPrincipal.get(grant.principalId).push(grant);
  });
  for (const list of byPrincipal.values()) Object.freeze(list);
  return { byId, byPrincipal };
}
