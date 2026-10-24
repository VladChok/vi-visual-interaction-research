// Access Manager backend for DO mode: the same store interface the Manager
// handler uses, implemented by calls to the Admin Worker (worker/admin/).
// Runs only inside the Manager's Node server — the admin URL and token never
// reach the browser page. The token travels in the Authorization header,
// never in a URL; nothing here logs.
//
// It also offers three capability methods the handler prefers when present
// (listUserStates, revokeActiveKey, revokeUserSession), because a remote user
// is addressed by userId rather than by local key/session ids.
import { randomToken } from '../worker/auth.mjs';

export function createRemoteAdminStore({ baseUrl, token, fetchImpl = fetch }) {
  const base = new URL(baseUrl);

  async function call(method, path, body) {
    const res = await fetchImpl(new URL(path, base).toString(), {
      method,
      redirect: 'error',
      headers: {
        authorization: 'Bearer ' + token,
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
