// UA-2b Permission Worker entry (UA-2b DESIGN R1, section 2a). The only
// Worker that binds the UaPermissionStore namespace (UA_PERMISSION_STORE).
// Other Workers get a service binding to ONE named entrypoint:
//
//   PermissionReader  snapshot() only — for the Gateway.
//   PermissionWriter  replace(), currentVersion(), getVersion(),
//                     listVersions() — for the admin plane.
//
// RPC exposes every public method of the bound class, inherited ones
// included (proved in tests/ua-g0-rpc-isolation.test.mjs), so the two
// classes share no base class beyond WorkerEntrypoint and the reader
// declares nothing but snapshot(). Helpers are module functions, never
// methods. The default export answers 404: there is no HTTP surface.
//
// Not wired into any deployed Worker in UA-2b.
import { WorkerEntrypoint } from 'cloudflare:workers';
import { OBJECT_NAME, UaPermissionStore } from './PermissionStore.mjs';
import { UNAVAILABLE } from './core.mjs';

export { UaPermissionStore };

function store(env) {
  const ns = env.UA_PERMISSION_STORE;
  return ns.get(ns.idFromName(OBJECT_NAME));
}

// Faults cross the boundary as the one generic error.
async function relay(fn) {
  try {
    return await fn();
  } catch {
    throw new Error(UNAVAILABLE);
  }
}

export class PermissionReader extends WorkerEntrypoint {
  // → exactly { policyVersion, document }.
  async snapshot() {
    return relay(async () => {
      const { policyVersion, document } = await store(this.env).snapshot();
      return { policyVersion, document };
    });
  }
}

export class PermissionWriter extends WorkerEntrypoint {
  async replace(document, expectedPolicyVersion, options) {
    return relay(() => store(this.env).replace(document, expectedPolicyVersion, options));
  }

  async currentVersion() {
    return relay(() => store(this.env).currentVersion());
  }

  async getVersion(policyVersion) {
    return relay(() => store(this.env).getVersion(policyVersion));
  }

  async listVersions(options) {
    return relay(() => store(this.env).listVersions(options));
  }
}

export default {
  async fetch() {
    return new Response('not found', { status: 404 });
  },
};
