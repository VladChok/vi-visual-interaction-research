// LOCAL DEV FALLBACK HARNESS for VI Access v0.2 — not Wrangler, not Durable
// Objects. Same rationale as scripts/serve-worker.mjs (v0.1): wraps the
// portable worker/v2/handler.mjs with a plain Node http server, a
// JSON-file-backed domain store (worker/v2/store.mjs createFileBackend —
// see that file's header on why this is a local stand-in, not a production
// guarantee), and an in-memory rate limiter. Runs on a separate port from
// the v0.1 gate so both can run side by side during parallel verification.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleRequest } from '../worker/v2/handler.mjs';
import { createDomainStore, createFileBackend } from '../worker/v2/store.mjs';
import { MemoryRateLimiter } from '../worker/rateLimit.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const siteDist = path.join(root, '.site-dist');
const storeFile = path.join(root, '.local-dev', 'access-v2-store.local.json');

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
  '.csv': 'text/csv; charset=utf-8',
};

function assetsFetch(request) {
  const url = new URL(request.url);
  const rel = url.pathname === '/' ? '/index.html' : url.pathname;
  const filePath = path.normalize(path.join(siteDist, rel));
  if (!filePath.startsWith(siteDist)) return new Response('Forbidden', { status: 403 });
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    return new Response('Not found', { status: 404 });
  }
  const body = fs.readFileSync(filePath);
  const type = CONTENT_TYPES[path.extname(filePath)] || 'application/octet-stream';
  return new Response(body, { headers: { 'content-type': type } });
}

// Node's http.ServerResponse.setHeader() overwrites same-named headers, so
// a login response's two Set-Cookie headers must be collapsed into one
// array value rather than two sequential setHeader() calls.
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

async function main() {
  if (!fs.existsSync(siteDist)) {
    console.error('Run `npm run build` first — .site-dist is missing.');
    process.exit(1);
  }

  const env = {
    STORE: createDomainStore(createFileBackend(storeFile)),
    ASSETS: { fetch: assetsFetch },
    AUTH_LOGIN_LIMITER: new MemoryRateLimiter({ limit: 5, windowMs: 60_000 }),
  };

  const port = Number(process.env.PORT || 4175);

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
      const request = new Request('http://127.0.0.1:' + port + nodeReq.url, {
        method: nodeReq.method,
        headers,
        body: hasBody ? Buffer.concat(chunks) : undefined,
      });
      const response = await handleRequest(request, env);
      nodeRes.statusCode = response.status;
      applyHeaders(nodeRes, response.headers);
      nodeRes.end(Buffer.from(await response.arrayBuffer()));
    } catch (err) {
      console.error(err);
      nodeRes.statusCode = 500;
      nodeRes.end('Internal error');
    }
  });

  server.listen(port, '127.0.0.1', () => {
    console.log(`VI Access v0.2 dev harness (local fallback, not Wrangler/Durable Objects): http://127.0.0.1:${port}/login`);
    console.log(`Local store (dev-only): ${storeFile}`);
    console.log('Use `npm run manager` to create/manage users and keys for this gate.');
  });
}

main();
