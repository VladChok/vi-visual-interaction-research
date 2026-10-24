// VI Access Manager — local-only OWNER server. Binds 127.0.0.1 explicitly;
// never 0.0.0.0. Generates a fresh owner token at startup (printed once) —
// restart the process to rotate it. No public admin route exists anywhere
// else; this is the only place these actions can be performed, and only
// from this machine, with this token.
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomToken } from '../worker/auth.mjs';
import { resolveManagerBackend } from './backend.mjs';
import { createManagerHandler } from './handler.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOST = '127.0.0.1';
const PORT = Number(process.env.MANAGER_PORT || 4176);
const origin = `http://${HOST}:${PORT}`;
const hostHeader = `${HOST}:${PORT}`;
const ownerToken = randomToken(24);

// Storage backend is explicit (manager/backend.mjs): local JSON store unless
// MANAGER_BACKEND=do points it at the Admin Worker.
const storeFile = path.join(root, '.local-dev', 'access-v2-store.local.json');
const backend = resolveManagerBackend(process.env, { localStoreFile: storeFile });
const handleManagerRequest = createManagerHandler({
  store: backend.store, ownerToken, origin, host: hostHeader, backendLabel: backend.label,
});

function applyHeaders(nodeRes, headers) {
  const map = new Map();
  for (const [key, value] of headers) {
    if (map.has(key)) {
      const existing = map.get(key);
      map.set(key, Array.isArray(existing) ? [...existing, value] : [existing, value]);
    } else {
      map.set(key, value);
    }
  }
  for (const [key, value] of map) nodeRes.setHeader(key, value);
}

const server = http.createServer(async (nodeReq, nodeRes) => {
  try {
    const chunks = [];
    for await (const chunk of nodeReq) chunks.push(chunk);
    const hasBody = chunks.length > 0 && nodeReq.method !== 'GET' && nodeReq.method !== 'HEAD';
    const headers = new Headers();
    for (const [key, value] of Object.entries(nodeReq.headers)) {
      if (Array.isArray(value)) value.forEach(v => headers.append(key, v));
      else if (value !== undefined) headers.set(key, value);
    }
    const request = new Request(origin + nodeReq.url, {
      method: nodeReq.method,
      headers,
      body: hasBody ? Buffer.concat(chunks) : undefined,
    });
    const response = await handleManagerRequest(request);
    nodeRes.statusCode = response.status;
    applyHeaders(nodeRes, response.headers);
    nodeRes.end(Buffer.from(await response.arrayBuffer()));
  } catch (err) {
    console.error(err);
    nodeRes.statusCode = 500;
    nodeRes.end('Internal error');
  }
});

server.listen(PORT, HOST, () => {
  console.log(`VI Access Manager (local, owner-only): ${origin}/`);
  console.log(`Storage: ${backend.label}`);
  console.log(`Owner token (enter it on the login screen, never in the URL): ${ownerToken}`);
  console.log('This token is shown once at startup — restart the process to rotate it.');
});
