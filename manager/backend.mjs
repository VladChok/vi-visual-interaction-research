// Chooses the Access Manager's storage backend from explicit configuration.
// Nothing switches automatically: without MANAGER_BACKEND the Manager keeps
// using the local JSON store exactly as before.
//
//   MANAGER_BACKEND=local (default)  .local-dev/access-v2-store.local.json
//   MANAGER_BACKEND=do               Admin Worker → SQLite Durable Objects
//     MANAGER_ADMIN_URL              http://127.0.0.1:<port> (plain http only
//                                    for loopback), or https://...
//     MANAGER_ADMIN_TOKEN_FILE       file outside the repo holding the admin
//                                    token (>= 32 chars) — never a CLI arg,
//                                    never in the page, never logged
import fs from 'node:fs';
import { createDomainStore, createFileBackend } from '../worker/v2/store.mjs';
import { createRemoteAdminStore } from './remoteStore.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
const TOKEN_RE = /^[A-Za-z0-9_-]{32,256}$/;

export function resolveManagerBackend(env, { localStoreFile, readFile = (p) => fs.readFileSync(p, 'utf8'), fetchImpl } = {}) {
  const mode = env.MANAGER_BACKEND || 'local';

  if (mode === 'local') {
    return { mode, label: 'local JSON store', store: createDomainStore(createFileBackend(localStoreFile)) };
  }

  if (mode === 'do') {
    let url;
    try {
      url = new URL(env.MANAGER_ADMIN_URL);
    } catch {
      throw new Error('MANAGER_ADMIN_URL is missing or invalid');
    }
    if (url.protocol === 'http:' && !LOOPBACK_HOSTS.has(url.hostname)) {
      throw new Error('MANAGER_ADMIN_URL must be https unless it is a loopback address');
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('MANAGER_ADMIN_URL must be http(s)');
    if (url.username || url.password || url.search) throw new Error('MANAGER_ADMIN_URL must not carry credentials or a query');
    if (!env.MANAGER_ADMIN_TOKEN_FILE) throw new Error('MANAGER_ADMIN_TOKEN_FILE is required in do mode');
    const token = readFile(env.MANAGER_ADMIN_TOKEN_FILE).trim();
    if (!TOKEN_RE.test(token)) throw new Error('admin token file must hold a token of 32+ base64url characters');
    return {
      mode,
      label: `Durable Objects via ${url.origin}`,
      store: createRemoteAdminStore({ baseUrl: url.origin, token, ...(fetchImpl ? { fetchImpl } : {}) }),
    };
  }

  throw new Error('MANAGER_BACKEND must be "local" or "do"');
}
