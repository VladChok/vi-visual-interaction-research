// NOT EXERCISED. Documents the intended production mapping of
// createDomainStore()'s interface (see worker/v2/store.mjs) onto a
// Cloudflare Durable Object class. No Durable Object namespace has been
// created, this file is not referenced by wrangler.toml, and it is never
// imported by any runtime code path in this pass.
//
// Real Durable Objects provide the atomicity this design needs natively — a
// single DO instance processes one request at a time. The Mutex in
// worker/v2/store.mjs is this project's LOCAL STAND-IN for that guarantee,
// not a simulation of it: a real DO-backed implementation would not need
// the Mutex at all, because the runtime already serializes access to the
// instance. Do not treat this stub as evidence the real DO implementation
// behaves identically to the local store — it has not been built or
// deployed.
export class AccessDurableObjectStub {
  constructor() {
    throw new Error('Not implemented — requires a real Cloudflare Durable Objects deploy, not created in this pass.');
  }

  // Intended method surface, matching worker/v2/store.mjs's createDomainStore()
  // one-to-one, so a future real implementation can be a drop-in replacement
  // for the local store behind the same call sites in worker/v2/handler.mjs:
  //
  // async fetch(request) {}            // DO entrypoint, routes to the methods below
  // async createUser(label) {}
  // async getUser(userId) {}
  // async listUsers() {}
  // async getKeysForUser(userId) {}
  // async getDeviceForUser(userId) {}
  // async getSession(sessionId) {}
  // async authenticate(rawKey, { deviceId }) {}
  // async validateSession(sessionId) {}
  // async touchSession(sessionId) {}
  // async revokeSession(sessionId) {}
  // async revokeKey(keyId) {}
  // async resetDevice(userId) {}
  // async replaceKey(userId, opts) {}
  // async setUserStatus(userId, status) {}
}
