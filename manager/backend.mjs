// Chooses the Access Manager's storage backend from explicit configuration.
// Nothing switches automatically: without MANAGER_BACKEND the Manager keeps
// using the local JSON store exactly as before.
//
//   MANAGER_BACKEND=local (default)  .local-dev/access-v2-store.local.json
//   MANAGER_BACKEND=do               Admin Worker (dev-token mode) → SQLite DOs
//     MANAGER_ADMIN_URL              http://127.0.0.1:<port> (plain http only
//                                    for loopback), or https://...
//     MANAGER_ADMIN_TOKEN_FILE       file outside the repo holding the admin
//                                    dev token (>= 32 chars) — never a CLI
//                                    arg, never in the page, never logged
//   MANAGER_BACKEND=access           Admin Worker (cloudflare-access mode,
//                                    P2.4-B2) → SQLite DOs, production path
//     MANAGER_ADMIN_URL              https://... only — no loopback exception,
//                                    this mode is the production one
//     MANAGER_ADMIN_CLIENT_ID_FILE       file outside the repo holding the
//     MANAGER_ADMIN_CLIENT_SECRET_FILE  Cloudflare Access service token's
//                                    Client ID / Client Secret — same rules
//                                    as the token file above: never a CLI
//                                    arg, never in the page, never logged.
//                                    Sent as CF-Access-Client-Id /
//                                    CF-Access-Client-Secret request headers
//                                    (manager/remoteStore.mjs); Cloudflare's
//                                    edge checks them before this Worker ever
//                                    sees the request.
import fs from 'node:fs';
import { createDomainStore, createFileBackend } from '../worker/v2/store.mjs';
import { createRemoteAdminStore } from './remoteStore.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
const TOKEN_RE = /^[A-Za-z0-9_-]{32,256}$/;
const CLIENT_ID_RE = /^[A-Za-z0-9-]{8,100}\.access$/;
// Cloudflare Access service-token Client Secret, the two documented formats
// (P2.4-C H-03): current "cfast_" + 40 alphanumeric characters + an
// 8-character checksum (secrets created from 2026-08-26), or the legacy
// 64-character hexadecimal secret, which keeps working without rotation.
const CLIENT_SECRET_RE = /^(?:cfast_[A-Za-z0-9]{48}|[0-9a-fA-F]{64})$/;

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

  if (mode === 'access') {
    let url;
    try {
      url = new URL(env.MANAGER_ADMIN_URL);
    } catch {
      throw new Error('MANAGER_ADMIN_URL is missing or invalid');
    }
    // No loopback exception here: this is explicitly the production mode,
    // and the Cloudflare Access service-token headers must only ever travel
    // over HTTPS.
    if (url.protocol !== 'https:') throw new Error('MANAGER_ADMIN_URL must be https in access mode');
    if (url.username || url.password || url.search) throw new Error('MANAGER_ADMIN_URL must not carry credentials or a query');
    if (!env.MANAGER_ADMIN_CLIENT_ID_FILE) throw new Error('MANAGER_ADMIN_CLIENT_ID_FILE is required in access mode');
    if (!env.MANAGER_ADMIN_CLIENT_SECRET_FILE) throw new Error('MANAGER_ADMIN_CLIENT_SECRET_FILE is required in access mode');
    const clientId = readFile(env.MANAGER_ADMIN_CLIENT_ID_FILE).trim();
    const clientSecret = readFile(env.MANAGER_ADMIN_CLIENT_SECRET_FILE).trim();
    if (!CLIENT_ID_RE.test(clientId)) throw new Error('admin client id file must hold a Cloudflare Access service token Client ID');
    if (!CLIENT_SECRET_RE.test(clientSecret)) throw new Error('admin client secret file must hold a Cloudflare Access service token Client Secret');
    return {
      mode,
      label: `Durable Objects via ${url.origin} (Cloudflare Access)`,
      store: createRemoteAdminStore({
        baseUrl: url.origin,
        serviceCredentials: { clientId, clientSecret },
        ...(fetchImpl ? { fetchImpl } : {}),
      }),
    };
  }

  throw new Error('MANAGER_BACKEND must be "local", "do" or "access"');
}
