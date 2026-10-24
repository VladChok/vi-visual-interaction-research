// Cloudflare Worker entry for the VI Access v0.2 Admin Worker (local Wrangler
// runtime only in P2.3 — see wrangler.admin.jsonc). Owns the AccessRegistry
// Durable Object; reaches each user's AccessUser object through a binding to
// the gateway Worker's class. Has no public route and serves no assets.
import { handleAdminRequest } from './handler.mjs';

export { AccessRegistry } from './AccessRegistry.mjs';

export default {
  fetch(request, env) {
    return handleAdminRequest(request, env);
  },
};
