// TEST-ONLY caller Worker for tests/ua-g0-rpc-isolation.test.mjs (UA-2b-G0),
// run in the local Wrangler runtime (Miniflare / workerd) — never deployed.
// The same module plays the Gateway, the Admin Worker and each deliberately
// misconfigured caller; only its Wrangler config (which binding it gets)
// differs. Every RPC attempt runs HERE, inside workerd, against the real
// service binding, so the test does not rely on TypeScript types, a JS
// wrapper or Miniflare's Node-side proxy.
//
// POST /call  { method, args } → calls env.PERMISSIONS[method](...args)
// POST /get   { prop }         → awaits the RPC property env.PERMISSIONS[prop]
// POST /env                    → binding names in env and ctx.exports keys
// POST /do-call { method, args } → a direct FakePolicyState stub (only when
//                                 the config wrongly binds STATE_DIRECT)
// Every answer is { value } or { error }, never a thrown request.

const json = (body) => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });

// A value that cannot cross as JSON (a stub, a function) is described, not sent.
function portable(value) {
  if (value === undefined) return { undefined: true };
  try {
    return { value: JSON.parse(JSON.stringify(value)) };
  } catch {
    return { nonJson: typeof value };
  }
}

const message = (err) => String(err?.message ?? err);

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    if (request.method !== 'POST') return json({ error: 'method_not_allowed' });
    const body = await request.json();
    if (pathname === '/env') {
      return json({ value: { bindings: Object.keys(env).sort(), exports: ctx.exports ? Object.keys(ctx.exports).sort() : null } });
    }
    if (pathname === '/do-call') {
      // A direct Durable Object stub, only if this Worker holds the namespace.
      const ns = env.STATE_DIRECT;
      if (ns === undefined) return json({ error: 'binding_missing' });
      try {
        const stub = ns.get(ns.idFromName('policy'));
        return json(portable(await stub[body.method](...body.args)));
      } catch (err) {
        return json({ error: message(err) });
      }
    }
    const binding = env.PERMISSIONS;
    if (binding === undefined) return json({ error: 'binding_missing' });
    try {
      if (pathname === '/get') {
        if (typeof body.prop !== 'string') return json({ error: 'bad_probe' });
        return json(portable(await binding[body.prop]));
      }
      if (pathname === '/call') {
        if (typeof body.method !== 'string' || !Array.isArray(body.args)) return json({ error: 'bad_probe' });
        // Called as binding[method](...) on purpose: on an RPC stub,
        // fn.apply(...) would itself be sent as a call to a method "apply".
        const kind = typeof binding[body.method];
        if (kind !== 'function') return json({ error: `not_callable:${kind}` });
        const result = await binding[body.method](...body.args);
        // A fetch() answer is a Response; report its status, not its body.
        if (result instanceof Response) return json({ value: { status: result.status } });
        return json(portable(result));
      }
    } catch (err) {
      return json({ error: message(err) });
    }
    return json({ error: 'unknown_probe' });
  },
};
