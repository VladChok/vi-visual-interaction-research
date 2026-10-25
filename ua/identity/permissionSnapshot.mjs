// In-memory reference PermissionStore. Not persistent and not the
// production store; it fixes the contract the gate depends on:
//
//   snapshot() → Promise<{ policyVersion, document }>
//     One whole `ua.policy/1` document, as of one point in time, as a fresh
//     deep copy. Never a cached or partial view.
//   replace(document, expectedPolicyVersion) → Promise<{ ok, ... }>
//     Compare-and-swap. The new document must compile under UA-1 and carry
//     policyVersion = expectedPolicyVersion + 1; anything else changes
//     nothing. The swap itself is one synchronous assignment, so a snapshot
//     sees either the old document or the new one, never a mix.
//
// The store does not interpret permissionVersion: whatever the document says
// is what the snapshot says.

import { compilePolicy } from '../authz/index.mjs';

export function createMemoryPermissionStore(initialDocument) {
  const first = compilePolicy(initialDocument);
  if (!first.ok) throw new Error('permission_store_invalid_initial_policy');
  let current = Object.freeze({ policyVersion: first.policy.policyVersion, text: JSON.stringify(initialDocument) });

  return Object.freeze({
    async snapshot() {
      const at = current;
      return { policyVersion: at.policyVersion, document: JSON.parse(at.text) };
    },

    async replace(document, expectedPolicyVersion) {
      let text;
      try {
        text = JSON.stringify(document);
      } catch {
        return { ok: false, reason: 'invalid_policy' };
      }
      const next = compilePolicy(typeof text === 'string' ? JSON.parse(text) : undefined);
      if (!next.ok) return { ok: false, reason: 'invalid_policy' };
      if (current.policyVersion !== expectedPolicyVersion) return { ok: false, reason: 'version_conflict', policyVersion: current.policyVersion };
      if (next.policy.policyVersion !== expectedPolicyVersion + 1) return { ok: false, reason: 'version_not_next', policyVersion: current.policyVersion };
      current = Object.freeze({ policyVersion: next.policy.policyVersion, text });
      return { ok: true, policyVersion: current.policyVersion };
    },

    async currentVersion() {
      return current.policyVersion;
    },
  });
}
