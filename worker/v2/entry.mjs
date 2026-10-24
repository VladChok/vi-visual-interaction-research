// Cloudflare Worker entry for VI Access v0.2 (local Wrangler runtime only in
// P2.2 — see wrangler.v2.jsonc). Exports the AccessUser Durable Object class
// and the auth gateway in front of Static Assets.
import { handleGatewayRequest } from './gateway.mjs';

export { AccessUser } from './do/AccessUser.mjs';

export default {
  fetch(request, env) {
    return handleGatewayRequest(request, env);
  },
};
