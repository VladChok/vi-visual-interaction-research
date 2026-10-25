// TEST-ONLY caller Worker for tests/ua-permissions-do.test.mjs (UA-2b-I1),
// run in the local Wrangler runtime (Miniflare / workerd) — never deployed.
// The same module plays the Gateway, the Admin Worker and each deliberately
// misconfigured caller; only its Wrangler config differs. Every RPC call
// runs HERE, inside workerd, against the real service binding.
//
// POST /call             { method, args } → env.PERMISSIONS[method](...args)
// POST /adapter-snapshot                  → createPermissionReader(env.PERMISSIONS).snapshot()
// POST /env                               → binding names in env
// POST /do-call          { method, args } → a direct UaPermissionStore stub, only
//                                           when the config wrongly binds STORE_DIRECT
// Every answer is { value } or { error }, never a thrown request.
import { createPermissionReader } from '../../../ua/permissions/adapter.mjs';

const json = (body) => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
const message = (err) => String(err?.message ?? err);

function portable(value) {
  if (value === undefined) return { undefined: true };
  try {
    return { value: JSON.parse(JSON.stringify(value)) };
  } catch {
    return { nonJson: typeof value };
  }
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (request.method !== 'POST') return json({ error: 'method_not_allowed' });
    const body = await request.json();
    try {
      if (pathname === '/env') return json({ value: { bindings: Object.keys(env).sort() } });
      if (pathname === '/adapter-snapshot') return json(portable(await createPermissionReader(env.PERMISSIONS).snapshot()));
      if (pathname === '/do-call') {
        const ns = env.STORE_DIRECT;
        if (ns === undefined) return json({ error: 'binding_missing' });
        const stub = ns.get(ns.idFromName('policy'));
        return json(portable(await stub[body.method](...body.args)));
      }
      if (pathname === '/call') {
        const binding = env.PERMISSIONS;
        if (binding === undefined) return json({ error: 'binding_missing' });
        if (typeof body.method !== 'string' || !Array.isArray(body.args)) return json({ error: 'bad_probe' });
        // binding[method](...) on purpose: fn.apply() on an RPC stub would be
        // sent as a call to a method named "apply".
        if (typeof binding[body.method] !== 'function') return json({ error: 'not_callable' });
        return json(portable(await binding[body.method](...body.args)));
      }
    } catch (err) {
      return json({ error: message(err) });
    }
    return json({ error: 'unknown_probe' });
  },
};
