// Snapshot adapter: turns a service binding to PermissionReader into the
// UA-2a PermissionStore contract the identity gate reads
// (ua/identity/permissionSnapshot.mjs):
//
//   snapshot() → Promise<{ policyVersion, document }>
//
// The result is checked (plain shape, document.policyVersion equal to
// policyVersion) and copied to exactly those two fields. A failed call or a
// malformed answer throws the one generic error, which the gate turns into
// DENY 503 permissions_unavailable. No cache, no retry, no fallback copy.
//
// The adapter has no write method, but it is not the protection: the
// Gateway must hold only a binding to PermissionReader (see worker.mjs).

import { UNAVAILABLE } from './core.mjs';

export function createPermissionReader(binding) {
  if (binding === null || binding === undefined || typeof binding.snapshot !== 'function') {
    throw new Error('permission_reader_unconfigured');
  }
  return Object.freeze({
    async snapshot() {
      let snap;
      try {
        snap = await binding.snapshot();
      } catch {
        throw new Error(UNAVAILABLE);
      }
      const ok = typeof snap === 'object' && snap !== null
        && Number.isSafeInteger(snap.policyVersion) && snap.policyVersion >= 1
        && typeof snap.document === 'object' && snap.document !== null && !Array.isArray(snap.document)
        && snap.document.policyVersion === snap.policyVersion;
      if (!ok) throw new Error(UNAVAILABLE);
      return { policyVersion: snap.policyVersion, document: snap.document };
    },
  });
}
