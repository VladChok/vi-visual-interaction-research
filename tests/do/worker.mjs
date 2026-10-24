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
  'resetDevice', 'replaceKey', 'setStatus', 'getState', 'advanceClock', 'jumpClockAtNextTransaction',
]);

export { AccessUser };

export class ClockedAccessUser extends AccessUser {
  #offsetMs = 0;
  #jumpAtNextTransactionMs = 0;

  constructor(ctx, env) {
    super(ctx, env);
    // Test seam for P2.4-C-FINAL F02: lets time pass exactly at the moment a
    // transaction starts — after all the pre-transaction async work — so a
    // test can prove the deadline is judged by a clock read INSIDE it.
    const storage = ctx.storage;
    const transactionSync = storage.transactionSync.bind(storage);
    Object.defineProperty(storage, 'transactionSync', {
      configurable: true,
      value: (fn) => transactionSync(() => {
        if (this.#jumpAtNextTransactionMs) {
          this.#offsetMs += this.#jumpAtNextTransactionMs;
          this.#jumpAtNextTransactionMs = 0;
        }
        return fn();
      }),
    });
  }

  now() {
    return Date.now() + this.#offsetMs;
  }

  // In-memory only: an evicted (restarted) object starts at real time again.
  advanceClock(ms) {
    this.#offsetMs += ms;
    return this.#offsetMs;
  }

  jumpClockAtNextTransaction(ms) {
    this.#jumpAtNextTransactionMs = ms;
    return ms;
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
