// LOCAL ONLY — runs the Atlas gateway (wrangler.v2.jsonc) and the Admin Worker
// (wrangler.admin.jsonc) in ONE Wrangler local runtime, so both act on the same
// Durable Objects:
//
//   http://127.0.0.1:8787   Atlas gateway (login, session check, assets)
//   http://127.0.0.1:8788   Admin Worker (for the Manager in DO mode)
//
// Why not two `wrangler dev` processes: Cloudflare documents Durable Object
// bindings via `script_name` inside one dev command, where only the primary
// Worker gets a port. Across two separate dev sessions, JS RPC from the Admin
// Worker to the gateway's AccessUser never reached the object (P2.3 testing),
// so the two would not share state. This launcher uses Wrangler's own local
// runtime API (createTestHarness: one Miniflare/workerd, several Workers).
//
// Secrets: a fresh ROUTING_SECRET and ADMIN_DEV_TOKEN are generated per start
// and kept in memory. The admin token is written to --admin-token-file (must
// be outside the repository; deleted on exit) for the Manager's
// MANAGER_ADMIN_TOKEN_FILE. State is temporary and ends with this process.
// Miniflare's Local Explorer (/cdn-cgi/*) is not forwarded. No account, no
// login, no remote bindings, no deploy.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

process.env.WRANGLER_SEND_METRICS = 'false';
const { createTestHarness } = await import('wrangler');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOST = '127.0.0.1';
const GATEWAY_PORT = Number(process.env.ACCESS_GATEWAY_PORT || 8787);
const ADMIN_PORT = Number(process.env.ACCESS_ADMIN_PORT || 8788);

const flag = process.argv.indexOf('--admin-token-file');
const tokenFile = flag > 0 ? path.resolve(process.argv[flag + 1] || '') : null;
if (!tokenFile || tokenFile.toLowerCase().startsWith(root.toLowerCase() + path.sep)) {
  console.error('Usage: node scripts/serve-access-cf-local.mjs --admin-token-file <path outside the repository>');
  process.exit(1);
}

if (!fs.existsSync(path.join(root, '.site-dist', 'index.html'))) {
  execFileSync(process.execPath, ['scripts/build-site.mjs'], { cwd: root, stdio: 'inherit' });
}

const adminToken = randomBytes(32).toString('base64url');
const server = createTestHarness({
  root,
  workers: [
    { configPath: 'wrangler.v2.jsonc', secrets: { ROUTING_SECRET: randomBytes(32).toString('base64url') } },
    { configPath: 'wrangler.admin.jsonc', vars: { ADMIN_AUTH_MODE: 'dev-token' }, secrets: { ADMIN_DEV_TOKEN: adminToken } },
  ],
});
await server.listen();
const admin = server.getWorker('vi-atlas-access-admin');
fs.writeFileSync(tokenFile, adminToken + '\n', { mode: 0o600 });

function frontServer(port, dispatch) {
  return http.createServer(async (nodeReq, nodeRes) => {
    try {
      if (nodeReq.url.startsWith('/cdn-cgi/')) {
        nodeRes.statusCode = 404;
        return nodeRes.end('Not found');
      }
      const chunks = [];
      for await (const chunk of nodeReq) chunks.push(chunk);
      const headers = new Headers();
      for (const [key, value] of Object.entries(nodeReq.headers)) {
        if (Array.isArray(value)) value.forEach(v => headers.append(key, v));
        else if (value !== undefined) headers.set(key, value);
      }
      const hasBody = nodeReq.method !== 'GET' && nodeReq.method !== 'HEAD' && chunks.length > 0;
      const response = await dispatch(`http://${HOST}:${port}${nodeReq.url}`, {
        method: nodeReq.method,
        headers,
        body: hasBody ? Buffer.concat(chunks) : undefined,
        redirect: 'manual',
      });
      nodeRes.statusCode = response.status;
      for (const [key, value] of response.headers) if (key !== 'set-cookie') nodeRes.setHeader(key, value);
      const cookies = response.headers.getSetCookie();
      if (cookies.length) nodeRes.setHeader('set-cookie', cookies);
      nodeRes.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      nodeRes.statusCode = 503;
      nodeRes.end('Unavailable');
    }
  }).listen(port, HOST);
}

const fronts = [
  frontServer(GATEWAY_PORT, (url, init) => server.fetch(url, init)),
  frontServer(ADMIN_PORT, (url, init) => admin.fetch(url, init)),
];

console.log(`Atlas gateway (local):   http://${HOST}:${GATEWAY_PORT}/login`);
console.log(`Admin Worker (local):    http://${HOST}:${ADMIN_PORT}  (token written to the file you passed)`);
console.log('State is temporary and ends with this process. Ctrl+C to stop.');

async function shutdown() {
  for (const front of fronts) front.close();
  try { fs.rmSync(tokenFile, { force: true }); } catch {}
  await server.close();
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
