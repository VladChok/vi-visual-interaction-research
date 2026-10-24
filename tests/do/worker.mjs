// TEST-ONLY Worker for tests/access-v2-do.test.mjs, run in the local Wrangler
// runtime (Miniflare / workerd) — never deployed. It exports the real
// AccessUser class unchanged, plus a subclass whose only difference is a
// controllable clock, so expiry can be tested without real waiting.
//
// POST /call relays one RPC call to a user's object and returns its result
// or error message as JSON. The test talks to objects through this relay
// rather than Miniflare's Node-side proxy, which does not carry RPC errors.
import { AccessUser } from '../../worker/v2/do/AccessUser.mjs';

const BINDINGS = new Set(['USER', 'CLOCKED_USER']);
const METHODS = new Set([
  'init', 'authenticate', 'validateSession', 'logout', 'revokeSession', 'revokeKey',
  'resetDevice', 'replaceKey', 'setStatus', 'getState', 'advanceClock',
]);

export { AccessUser };

export class ClockedAccessUser extends AccessUser {
  #offsetMs = 0;

  now() {
    return Date.now() + this.#offsetMs;
  }

  // In-memory only: an evicted (restarted) object starts at real time again.
  advanceClock(ms) {
    this.#offsetMs += ms;
    return this.#offsetMs;
  }
}

export default {
  async fetch(request, env) {
    if (request.method !== 'POST' || new URL(request.url).pathname !== '/call') {
      return new Response('Not found', { status: 404 });
    }
    const { binding, userId, method, args = [] } = await request.json();
    if (!BINDINGS.has(binding) || !METHODS.has(method)) return new Response('Bad request', { status: 400 });
    const namespace = env[binding];
    const stub = namespace.get(namespace.idFromName('user:' + userId));
    try {
      return Response.json({ value: (await stub[method](...args)) ?? null });
    } catch (err) {
      return Response.json({ error: String(err?.message ?? err) });
    }
  },
};
