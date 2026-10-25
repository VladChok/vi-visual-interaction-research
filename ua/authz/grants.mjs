// authorizeGrantChange(actor, change, policy) → Decision.
//
// Answers whether `actor` may add or remove one grant. It changes nothing:
// applying an allowed change and raising permissionVersion is the job of the
// storage layer (UA-2).
//
//   { op: "add",    grant: { grantId, principalId, applicationId, role, resourceId } }
//   { op: "remove", applicationId, grantId }
//
// Order: shape → reserved application → actor holds ua.grants.write on
// ua:application/<app> (the full authorize() chain, so a disabled, stale or
// unknown actor is refused for the same reasons) → the change itself.
// Grants of the built-in `ua` application are never changed here: they come
// only from the OWNER's policy document. An actor never adds a grant for
// itself.

import {
  INVALID,
  UA_APPLICATION,
  UA_GRANTS_WRITE,
  isApplicationId,
  isGrantId,
  isPrincipalId,
  isRoleId,
  parseResourceId,
  plainEntries,
  readRecord,
} from './contracts.mjs';
import { evaluate } from './authorize.mjs';
import { makeDecision } from './decision.mjs';
import { GRANT_KEYS, grantTuple, policyState } from './policy.mjs';
import { ALLOW, DENY, REASONS } from './reasons.mjs';

const ADD_KEYS = Object.freeze(['op', 'grant']);
const REMOVE_KEYS = Object.freeze(['op', 'applicationId', 'grantId']);

export function authorizeGrantChange(actor, change, policy) {
  try {
    return evaluateChange(actor, change, policy);
  } catch {
    return makeDecision(DENY, REASONS.INTERNAL_ERROR);
  }
}

function evaluateChange(actor, change, policy) {
  const state = policyState(policy);
  if (state === null) return makeDecision(DENY, REASONS.MALFORMED_POLICY);

  const parsed = readChange(change);
  if (parsed === INVALID) return makeDecision(DENY, REASONS.MALFORMED_INPUT, { policyVersion: state.policyVersion });
  const target = parsed.applicationId;
  if (target === UA_APPLICATION) {
    return makeDecision(DENY, REASONS.RESERVED_APPLICATION, { policyVersion: state.policyVersion, applicationId: UA_APPLICATION });
  }

  const resourceId = `${UA_APPLICATION}:application/${target}`;
  const permit = evaluate(actor, UA_APPLICATION, resourceId, UA_GRANTS_WRITE, policy);
  if (permit.decision !== ALLOW) return permit;

  const ctx = {
    policyVersion: state.policyVersion,
    principalId: permit.principalId,
    applicationId: UA_APPLICATION,
    resourceId,
    action: UA_GRANTS_WRITE,
  };
  const deny = (reason) => makeDecision(DENY, reason, ctx);
  // A grant on ua:application/<target> only compiles when <target> is a
  // declared application, so this lookup cannot miss once permit is ALLOW.
  const app = state.applications.get(target);

  if (parsed.op === 'add') {
    const grant = parsed.grant;
    if (grant.principalId === permit.principalId) return deny(REASONS.SELF_GRANT);
    if (!state.principals.has(grant.principalId)) return deny(REASONS.UNKNOWN_RECIPIENT);
    if (!app.roles.has(grant.role)) return deny(REASONS.UNKNOWN_ROLE);
    const resource = parseResourceId(grant.resourceId);
    if (resource.applicationId !== target) return deny(REASONS.RESOURCE_APPLICATION_MISMATCH);
    if (!app.resourceTypes.has(resource.type)) return deny(REASONS.UNKNOWN_RESOURCE_TYPE);
    if (state.grantsById.has(grant.grantId)) return deny(REASONS.GRANT_CONFLICT);
    const tuple = grantTuple(grant);
    for (const existing of state.grantsByPrincipal.get(grant.principalId) ?? []) {
      if (grantTuple(existing) === tuple) return deny(REASONS.GRANT_CONFLICT);
    }
  } else {
    const existing = state.grantsById.get(parsed.grantId);
    if (existing === undefined || existing.applicationId !== target) return deny(REASONS.UNKNOWN_GRANT);
  }
  return makeDecision(ALLOW, REASONS.GRANTED, { ...ctx, matchedGrants: permit.matchedGrants });
}

// A frozen snapshot of the change, or INVALID. Arbitrary extra fields are
// refused at both levels.
function readChange(change) {
  const { entries } = plainEntries(change, REMOVE_KEYS.length);
  if (!entries) return INVALID;
  const op = entries.get('op');
  if (op === 'add') {
    const r = readRecord(change, ADD_KEYS);
    if (r === INVALID || r.op !== op) return INVALID;
    const g = readRecord(r.grant, GRANT_KEYS);
    if (g === INVALID) return INVALID;
    if (!isGrantId(g.grantId) || !isPrincipalId(g.principalId) || !isApplicationId(g.applicationId)) return INVALID;
    if (!isRoleId(g.role) || parseResourceId(g.resourceId) === null) return INVALID;
    const grant = Object.freeze({
      grantId: g.grantId,
      principalId: g.principalId,
      applicationId: g.applicationId,
      role: g.role,
      resourceId: g.resourceId,
    });
    return Object.freeze({ op, applicationId: grant.applicationId, grant });
  }
  if (op === 'remove') {
    const r = readRecord(change, REMOVE_KEYS);
    if (r === INVALID || r.op !== op) return INVALID;
    if (!isApplicationId(r.applicationId) || !isGrantId(r.grantId)) return INVALID;
    return Object.freeze({ op, applicationId: r.applicationId, grantId: r.grantId });
  }
  return INVALID;
}
