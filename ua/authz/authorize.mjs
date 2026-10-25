// authorize(principal, application, resource, action, policy) → Decision.
//
// Deny by default. The checks run in the fixed order below and the first one
// that fails decides the reason, so the same input always yields the same
// Decision. ALLOW is reachable only at the very end, and only through an
// explicit grant that names this principal, this application, this exact
// resource and a role of this application that lists this exact action.
// Identifiers are compared whole with ===; lookups go through Map and Set,
// never through object keys, so prototype names are plain strings here.

import {
  INVALID,
  isApplicationId,
  parseActionId,
  parseResourceId,
  readPrincipal,
} from './contracts.mjs';
import { makeDecision } from './decision.mjs';
import { policyState } from './policy.mjs';
import { ALLOW, DENY, REASONS } from './reasons.mjs';

export function authorize(principal, application, resource, action, policy) {
  try {
    return evaluate(principal, application, resource, action, policy);
  } catch {
    return makeDecision(DENY, REASONS.INTERNAL_ERROR);
  }
}

// The unguarded evaluation, shared with grants.mjs (which has its own guard).
export function evaluate(principal, application, resource, action, policy) {
  // 1. Only a handle produced by compilePolicy() is a policy.
  const state = policyState(policy);
  if (state === null) return makeDecision(DENY, REASONS.MALFORMED_POLICY);

  // 2. Shape of all four inputs. Only well-formed parts are echoed back.
  const ctx = { policyVersion: state.policyVersion };
  const who = readPrincipal(principal);
  const appId = isApplicationId(application) ? application : null;
  const res = parseResourceId(resource);
  const act = parseActionId(action);
  if (who !== INVALID) ctx.principalId = who.id;
  if (appId !== null) ctx.applicationId = appId;
  if (res !== null) ctx.resourceId = resource;
  if (act !== null) ctx.action = action;
  const deny = (reason) => makeDecision(DENY, reason, ctx);
  if (who === INVALID || appId === null || res === null || act === null) return deny(REASONS.MALFORMED_INPUT);

  // 3–7. The principal snapshot handed in by the caller.
  if (who.kind !== 'user') return deny(REASONS.PRINCIPAL_KIND_UNSUPPORTED);
  if (!state.principals.has(who.id)) return deny(REASONS.UNKNOWN_PRINCIPAL);
  if (who.status !== 'active') return deny(REASONS.PRINCIPAL_DISABLED);
  if (who.session !== 'active') return deny(REASONS.SESSION_INACTIVE);
  if (who.permissionVersion !== state.principals.get(who.id)) return deny(REASONS.STALE_PERMISSION_VERSION);

  // 8–9. The application.
  const app = state.applications.get(appId);
  if (app === undefined) return deny(REASONS.UNKNOWN_APPLICATION);
  if (!app.enabled) return deny(REASONS.APPLICATION_DISABLED);

  // 10–11. The resource belongs to exactly this application.
  if (res.applicationId !== appId) return deny(REASONS.RESOURCE_APPLICATION_MISMATCH);
  if (!app.resourceTypes.has(res.type)) return deny(REASONS.UNKNOWN_RESOURCE_TYPE);

  // 12–14. The action belongs to exactly this application and resource type.
  if (act.applicationId !== appId) return deny(REASONS.ACTION_APPLICATION_MISMATCH);
  const actionType = app.actions.get(action);
  if (actionType === undefined) return deny(REASONS.UNKNOWN_ACTION);
  if (actionType !== res.type) return deny(REASONS.ACTION_RESOURCE_MISMATCH);

  // 15. An explicit grant.
  const matched = [];
  for (const grant of state.grantsByPrincipal.get(who.id) ?? []) {
    if (grant.applicationId !== appId) continue;
    if (grant.resourceId !== resource) continue;
    if (!app.roles.get(grant.role).has(action)) continue;
    matched.push(grant.grantId);
  }
  if (matched.length === 0) return deny(REASONS.NO_GRANT);
  matched.sort();
  return makeDecision(ALLOW, REASONS.GRANTED, { ...ctx, matchedGrants: matched });
}
