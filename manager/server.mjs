// VI Access Manager — local-only OWNER server. Binds 127.0.0.1 explicitly;
// never 0.0.0.0. Generates a fresh owner token at startup (printed once) —
// restart the process to rotate it. No public admin route exists anywhere
// else; this is the only place these actions can be performed, and only
// from this machine, with this token.
//
// The Node <-> fetch-Request bridge (createNodeBridge) is exported so tests
// can exercise its Host check and bounded body reading directly, against a
// throwaway handler/port, without ever starting — or needing the owner
// token of — the real singleton below. Everything from here down only runs
// when this file is executed directly (`npm run manager`), guarded by
// isMainModule, so importing the module for its exports is side-effect free.
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomToken } from '../worker/auth.mjs';
import { resolveManagerBackend } from './backend.mjs';
import { createManagerHandler } from './handler.mjs';

const HOST = '127.0.0.1';

// Request bodies on this server are small owner-dashboard JSON payloads
// (a label, a status, an expected key version) — never Atlas content or
// bulk data. 4096 bytes matches the same ceiling used by the Atlas gateway
// and the Admin Worker for the same kind of payload.
export const MAX_BODY_BYTES = 4096;

export function applyHeaders(nodeRes, headers) {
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

// Reads nodeReq into a Buffer without ever holding more than maxBytes: a
// declared Content-Length over the limit is rejected before a single byte
// is read; otherwise a running count across 'data' events is the real guard,
// which also catches chunked bodies (no Content-Length) and a declared
// length that understates the real one. The moment the count is exceeded,
// listening stops (no further bytes are buffered) and the caller gets a
// rejection instead of a Buffer — Buffer.concat only ever sees the chunks
// collected while still under the limit.
function readBoundedBody(nodeReq, maxBytes) {
  return new Promise((resolve, reject) => {
    const declared = Number(nodeReq.headers['content-length']);
    if (Number.isFinite(declared) && declared > maxBytes) {
      reject(new Error('oversized'));
      return;
    }
    const chunks = [];
    let total = 0;
    function onData(chunk) {
      total += chunk.length;
      if (total > maxBytes) {
        cleanup();
        nodeReq.pause();
        reject(new Error('oversized'));
        return;
      }
      chunks.push(chunk);
    }
    function onEnd() {
      cleanup();
      resolve(Buffer.concat(chunks));
    }
    function onError(err) {
      cleanup();
      reject(err);
    }
    function cleanup() {
      nodeReq.off('data', onData);
      nodeReq.off('end', onEnd);
      nodeReq.off('error', onError);
    }
    nodeReq.on('data', onData);
    nodeReq.on('end', onEnd);
    nodeReq.on('error', onError);
  });
}

// The Node request listener: checks the expected Host *before* touching the
// body stream at all (a mismatched Host is rejected without buffering
// anything), then reads a bounded body and only ever calls
// handleManagerRequest with a body that was within the limit — an oversized
// request never reaches it.
export function createNodeBridge({ handleManagerRequest, hostHeader, maxBodyBytes, origin }) {
  return async function requestListener(nodeReq, nodeRes) {
    // A request we reject without ever reading (wrong Host, declared
    // oversize) is left with an unconsumed body; swallow any resulting
    // socket error instead of letting it surface as an unhandled exception.
    nodeReq.on('error', () => {});
    try {
      if (nodeReq.headers.host !== hostHeader) {
        nodeRes.statusCode = 403;
        nodeRes.end('Forbidden (host)');
        return;
      }

      let body;
      try {
        body = await readBoundedBody(nodeReq, maxBodyBytes);
      } catch {
        nodeRes.statusCode = 413;
        nodeRes.end(JSON.stringify({ error: 'payload_too_large' }));
        nodeRes.on('finish', () => nodeReq.destroy());
        return;
      }
      const hasBody = body.length > 0 && nodeReq.method !== 'GET' && nodeReq.method !== 'HEAD';

      const headers = new Headers();
      for (const [key, value] of Object.entries(nodeReq.headers)) {
        if (Array.isArray(value)) value.forEach(v => headers.append(key, v));
        else if (value !== undefined) headers.set(key, value);
      }
      const request = new Request((origin ?? `http://${hostHeader}`) + nodeReq.url, {
        method: nodeReq.method,
        headers,
        body: hasBody ? body : undefined,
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
  };
}

const isMainModule = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);

if (isMainModule) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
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

  const requestListener = createNodeBridge({ handleManagerRequest, hostHeader, maxBodyBytes: MAX_BODY_BYTES, origin });
  const server = http.createServer(requestListener);

  server.listen(PORT, HOST, () => {
    console.log(`VI Access Manager (local, owner-only): ${origin}/`);
    console.log(`Storage: ${backend.label}`);
    console.log(`Owner token (enter it on the login screen, never in the URL): ${ownerToken}`);
    console.log('This token is shown once at startup — restart the process to rotate it.');
  });
}
