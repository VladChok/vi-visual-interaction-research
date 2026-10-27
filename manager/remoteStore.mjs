// Access Manager backend for DO mode: the same store interface the Manager
// handler uses, implemented by calls to the Admin Worker (worker/admin/).
// Runs only inside the Manager's Node server — the admin URL and any
// credential never reach the browser page. Credentials travel only in
// request headers, never in a URL; nothing here logs.
//
// Two ways to authenticate to the Admin Worker, matching its two auth modes
// (worker/admin/auth.mjs): `token` sends the local dev-token Bearer header;
// `serviceCredentials` sends the Cloudflare Access service-token headers
// (CF-Access-Client-Id / CF-Access-Client-Secret) instead — Cloudflare's edge
// checks those against the Access application's Service Auth policy and only
// then attaches the Cf-Access-Jwt-Assertion the Admin Worker actually
// verifies; this module never constructs or sees that JWT itself. Exactly
// one of the two is expected per instance (manager/backend.mjs picks which).
//
// It also offers three capability methods the handler prefers when present
// (listUserStates, revokeActiveKey, revokeUserSession), because a remote user
// is addressed by userId rather than by local key/session ids.
import { randomToken } from '../worker/auth.mjs';

export function createRemoteAdminStore({ baseUrl, token, serviceCredentials, fetchImpl = fetch }) {
  const base = new URL(baseUrl);
  const authHeaders = serviceCredentials
    ? { 'cf-access-client-id': serviceCredentials.clientId, 'cf-access-client-secret': serviceCredentials.clientSecret }
    : { authorization: 'Bearer ' + token };

  async function call(method, path, body) {
    const res = await fetchImpl(new URL(path, base).toString(), {
      method,
      redirect: 'error',
      headers: {
        ...authHeaders,
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    return { status: res.status, data };
  }

  // 2xx → data; 404/409 → a { ok: false } the handler maps to its own errors;
  // anything else (401, 503, network) throws, and the Manager answers 500.
  function expect(result) {
    if (result.status >= 200 && result.status < 300) return result.data;
    if (result.status === 404 || result.status === 409) return { ok: false, error: result.data.error ?? 'not_found' };
    throw new Error('admin_backend_' + result.status);
  }

  const userPath = (userId) => '/admin/users/' + encodeURIComponent(userId);

  return {
    backend: 'do',

    async listUserStates() {
      return expect(await call('GET', '/admin/users')).users;
    },

    // P2.4-B4: one requestId per OWNER click. If the response is lost (network
    // error) or the Admin Worker reports an incomplete creation (503), the same
    // requestId is retried once — never a fresh one, which would create a
    // second user. A creation that already happened answers 409
    // already_created: the raw key is not recoverable and the OWNER must
    // explicitly replace it.
    // keyTtlSeconds (P2.6) travels with the same requestId on the retry, so
    // the Admin Worker records one key policy for the creation.
    async createUser(label, { keyTtlSeconds = null } = {}) {
      const requestId = randomToken(16);
      const body = { label, requestId, ...(keyTtlSeconds === null ? {} : { keyTtlSeconds }) };
      let result;
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          result = await call('POST', '/admin/users', body);
        } catch {
          result = null;
          continue;
        }
        if (result.status !== 503) break;
      }
      if (!result) throw new Error('admin_backend_unreachable');
      if (result.status === 201) {
        return {
          user: result.data.user,
          rawKey: result.data.rawKey,
          registryState: result.data.registryState,
          ...(result.data.recovery ? { recovery: result.data.recovery } : {}),
        };
      }
      if (result.status === 409 || (result.status === 503 && result.data.error === 'creation_incomplete')) {
        return { ok: false, status: result.status, error: result.data.error, userId: result.data.userId, recovery: result.data.recovery };
      }
      throw new Error('admin_backend_' + result.status);
    },

    async getRecovery() {
      return expect(await call('GET', '/admin/recovery'));
    },

    async reconcileRecovery() {
      return expect(await call('POST', '/admin/recovery/reconcile', {}));
    },

    // decision is only for a pre-v2 pending user whose key policy is unknown:
    // { keyPolicy: 'none' } or { keyPolicy: 'ttl', keyTtlSeconds: N }.
    async completeCreation(userId, decision = {}) {
      const result = await call('POST', '/admin/recovery/' + encodeURIComponent(userId) + '/complete', decision);
      if (result.status === 201) {
        return { ok: true, user: result.data.user, rawKey: result.data.rawKey, registryState: result.data.registryState };
      }
      if (result.status === 400 || result.status === 404 || result.status === 409) {
        return { ok: false, status: result.status, error: result.data.error, userId: result.data.userId, recovery: result.data.recovery };
      }
      throw new Error('admin_backend_' + result.status);
    },

    async revokeActiveKey(userId) {
      return expect(await call('POST', userPath(userId) + '/revoke-key', {}));
    },

    async revokeUserSession(userId) {
      return expect(await call('POST', userPath(userId) + '/revoke-session', {}));
    },

    async resetDevice(userId) {
      return expect(await call('POST', userPath(userId) + '/reset-device', {}));
    },

    // expectedKeyVersion (P2.6-R1) is the version the OWNER saw; only when it
    // is absent is the current one read first.
    async replaceKey(userId, { ttlSeconds = null, expectedKeyVersion } = {}) {
      let version = expectedKeyVersion;
      if (version === undefined) {
        const state = expect(await call('GET', userPath(userId)));
        if (state.ok === false) return state;
        version = state.user.keyVersion;
      }
      const replaced = expect(await call('POST', userPath(userId) + '/replace-key', {
        expectedKeyVersion: version,
        ...(ttlSeconds === null ? {} : { keyTtlSeconds: ttlSeconds }),
      }));
      if (replaced.ok === false) return replaced;
      return { ok: true, rawKey: replaced.rawKey, key: replaced.key };
    },

    async setUserStatus(userId, status) {
      return expect(await call('POST', userPath(userId) + '/status', { status }));
    },
  };
}
