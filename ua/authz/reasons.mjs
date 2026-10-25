// Machine-readable reason codes carried by every UA-1 Decision. The order in
// which authorize() checks them lives in authorize.mjs; this file only names
// them, so callers and tests never compare against bare strings.

export const ALLOW = 'ALLOW';
export const DENY = 'DENY';

export const REASONS = Object.freeze({
  GRANTED: 'granted',

  INTERNAL_ERROR: 'internal_error',
  MALFORMED_POLICY: 'malformed_policy',
  MALFORMED_INPUT: 'malformed_input',

  PRINCIPAL_KIND_UNSUPPORTED: 'principal_kind_unsupported',
  UNKNOWN_PRINCIPAL: 'unknown_principal',
  PRINCIPAL_DISABLED: 'principal_disabled',
  SESSION_INACTIVE: 'session_inactive',
  STALE_PERMISSION_VERSION: 'stale_permission_version',

  UNKNOWN_APPLICATION: 'unknown_application',
  APPLICATION_DISABLED: 'application_disabled',
  RESOURCE_APPLICATION_MISMATCH: 'resource_application_mismatch',
  UNKNOWN_RESOURCE_TYPE: 'unknown_resource_type',
  ACTION_APPLICATION_MISMATCH: 'action_application_mismatch',
  UNKNOWN_ACTION: 'unknown_action',
  ACTION_RESOURCE_MISMATCH: 'action_resource_mismatch',
  NO_GRANT: 'no_grant',

  // authorizeGrantChange() only.
  RESERVED_APPLICATION: 'reserved_application',
  SELF_GRANT: 'self_grant',
  UNKNOWN_RECIPIENT: 'unknown_recipient',
  UNKNOWN_ROLE: 'unknown_role',
  GRANT_CONFLICT: 'grant_conflict',
  UNKNOWN_GRANT: 'unknown_grant',
});
