// LOCAL DEV FALLBACK HARNESS — not Wrangler.
//
// Wrangler is not installed in this environment (no network install was
// performed, per the "local implementation only" constraint). This script
// wraps the same worker/handler.mjs that would run under Cloudflare Workers
// with a plain Node http server, a JSON-file-backed KV (worker/kv.mjs
// createFileKv — see its header comment on why this is not representative
// of real Cloudflare KV), and an in-memory rate limiter (see
// worker/rateLimit.mjs). It exists only to exercise the gate end-to-end
// locally; it is not a production guarantee and must not be deployed.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleRequest } from '../worker/handler.mjs';
import { createFileKv } from '../worker/kv.mjs';
import { MemoryRateLimiter } from '../worker/rateLimit.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const siteDist = path.join(root, '.site-dist');
const kvFile = path.join(root, '.local-dev', 'access-keys.local.json');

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

async function main() {
  if (!fs.existsSync(siteDist)) {
    console.error('Run `npm run build` first — .site-dist is missing.');
    process.exit(1);
  }

  const env = {
    ACCESS_KV: createFileKv(kvFile),
    ASSETS: { fetch: assetsFetch },
    AUTH_LOGIN_LIMITER: new MemoryRateLimiter({ limit: 5, windowMs: 60_000 }),
  };

  const port = Number(process.env.PORT || 4174);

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
      for (const [key, value] of response.headers) nodeRes.setHeader(key, value);
      const buf = Buffer.from(await response.arrayBuffer());
      nodeRes.end(buf);
    } catch (err) {
      console.error(err);
      nodeRes.statusCode = 500;
      nodeRes.end('Internal error');
    }
  });

  server.listen(port, '127.0.0.1', () => {
    console.log(`VI Atlas private-access dev harness (local fallback, not Wrangler): http://127.0.0.1:${port}/login`);
    console.log(`Local key store (dev-only): ${kvFile}`);
  });
}

main();
