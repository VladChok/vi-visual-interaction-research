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

    async createUser(label) {
      const created = expect(await call('POST', '/admin/users', { label, requestId: randomToken(16) }));
      if (created.ok === false) throw new Error('admin_backend_conflict');
      return { user: created.user, rawKey: created.rawKey };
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

    async replaceKey(userId) {
      const state = expect(await call('GET', userPath(userId)));
      if (state.ok === false) return state;
      const replaced = expect(await call('POST', userPath(userId) + '/replace-key', { expectedKeyVersion: state.user.keyVersion }));
      if (replaced.ok === false) return replaced;
      return { ok: true, rawKey: replaced.rawKey, key: replaced.key };
    },

    async setUserStatus(userId, status) {
      return expect(await call('POST', userPath(userId) + '/status', { status }));
    },
  };
}
