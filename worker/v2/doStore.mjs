// Cloudflare store adapter for the v0.2 gateway: routes each key or session
// token to its user's AccessUser Durable Object (worker/v2/do/AccessUser.mjs).
//
// Routing: the token names its object via userId, but userId is not trusted
// on its own — the HMAC routing tag must verify under ROUTING_SECRET before
// any object is contacted, so invented userIds never reach (or wake) an
// object. The tag still proves nothing about the holder: the secret part is
// checked inside the object against its stored digest.
//
// Fail closed: a missing binding or routing secret throws at construction,
// and object/storage errors propagate; the gateway turns both into a 503.
import { hasValidTag, parseKey, parseSessionToken } from './do/keyFormat.mjs';

const MIN_ROUTING_SECRET_LENGTH = 32;

export function createDurableObjectStore(env) {
  const namespace = env?.ACCESS_USER;
  const routingSecret = env?.ROUTING_SECRET;
  if (!namespace || typeof namespace.idFromName !== 'function' || typeof namespace.get !== 'function') {
    throw new Error('store_unconfigured');
  }
  if (typeof routingSecret !== 'string' || routingSecret.length < MIN_ROUTING_SECRET_LENGTH) {
    throw new Error('store_unconfigured');
  }

  const stubFor = (userId) => namespace.get(namespace.idFromName('user:' + userId));

  async function route(parsed) {
    if (!parsed) return null;
    if (!(await hasValidTag(routingSecret, parsed.userId, parsed.tag))) return null;
    return stubFor(parsed.userId);
  }

  return {
    async authenticate(rawKey, deviceToken) {
      const stub = await route(parseKey(rawKey));
      if (!stub) return { ok: false, reason: 'invalid_key' };
      return stub.authenticate(rawKey, deviceToken ?? null);
    },

    async validateSession(sessionToken) {
      const stub = await route(parseSessionToken(sessionToken));
      if (!stub) return null;
      return stub.validateSession(sessionToken);
    },

    async logout(sessionToken) {
      const stub = await route(parseSessionToken(sessionToken));
      if (!stub) return { ok: false };
      return stub.logout(sessionToken);
    },
  };
}
