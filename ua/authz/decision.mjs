// The one Decision shape returned by authorize() and authorizeGrantChange().
// Only identifiers that already passed their grammar are echoed back; any
// other field is null, so malformed input never reaches an audit log. No
// session, device or key material is ever part of a Decision.

import { ALLOW } from './reasons.mjs';

export function makeDecision(decision, reason, context = {}) {
  return Object.freeze({
    decision,
    reason,
    policyVersion: context.policyVersion ?? null,
    principalId: context.principalId ?? null,
    applicationId: context.applicationId ?? null,
    resourceId: context.resourceId ?? null,
    action: context.action ?? null,
    matchedGrants: Object.freeze(decision === ALLOW ? [...context.matchedGrants] : []),
  });
}
