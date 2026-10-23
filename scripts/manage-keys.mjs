// OWNER-only CLI for VI Atlas access keys. No HTTP admin route exists or is
// planned — this is a local command-line tool only.
//
// Backed by the same JSON-file KV fallback used by scripts/serve-worker.mjs
// (worker/kv.mjs createFileKv) — see that file's header for why this is a
// local-dev stand-in, not a production KV. A real deploy would run the
// equivalent of these operations against the real Cloudflare KV namespace
// (e.g. via `wrangler kv key put/list/delete`) instead.
//
// Raw keys are shown exactly once, at generation time, and never stored or
// re-displayed afterwards.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createFileKv } from '../worker/kv.mjs';
import { sha256Hex, randomToken, keyRecordKey } from '../worker/auth.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const kvFile = path.join(root, '.local-dev', 'access-keys.local.json');
const kv = createFileKv(kvFile);

function usage() {
  console.log(`Usage:
  node scripts/manage-keys.mjs generate <label> [--days N]
  node scripts/manage-keys.mjs list
  node scripts/manage-keys.mjs revoke <label-or-hash-prefix>
`);
}

async function generate(label, days) {
  if (!label) { console.error('label required'); process.exitCode = 1; return; }
  const raw = randomToken(24);
  const hash = await sha256Hex(raw);
  const expiresAt = days ? new Date(Date.now() + days * 86_400_000).toISOString() : null;
  await kv.put(keyRecordKey(hash), JSON.stringify({
    label,
    status: 'active',
    createdAt: new Date().toISOString(),
    expiresAt,
  }));
  console.log('New access key generated. This raw key is shown ONCE below — store it securely now:');
  console.log(raw);
  console.log(`label=${label} hash=${hash.slice(0, 12)}… expires=${expiresAt || 'never'}`);
}

async function list() {
  const { keys } = await kv.list({ prefix: 'key:' });
  if (!keys.length) { console.log('No keys recorded.'); return; }
  for (const { name } of keys) {
    const raw = await kv.get(name);
    if (!raw) continue;
    const record = JSON.parse(raw);
    const hash = name.slice('key:'.length);
    console.log(`${hash.slice(0, 12)}…  label=${record.label}  status=${record.status}  expires=${record.expiresAt || 'never'}  created=${record.createdAt}`);
  }
}

async function revoke(labelOrHashPrefix) {
  if (!labelOrHashPrefix) { console.error('label or hash prefix required'); process.exitCode = 1; return; }
  const { keys } = await kv.list({ prefix: 'key:' });
  let matched = 0;
  for (const { name } of keys) {
    const raw = await kv.get(name);
    if (!raw) continue;
    const record = JSON.parse(raw);
    const hash = name.slice('key:'.length);
    if (record.label === labelOrHashPrefix || hash.startsWith(labelOrHashPrefix)) {
      record.status = 'revoked';
      await kv.put(name, JSON.stringify(record));
      console.log(`Revoked: label=${record.label} hash=${hash.slice(0, 12)}…`);
      matched++;
    }
  }
  if (!matched) console.log('No matching key found.');
}

const [, , cmd, arg, ...rest] = process.argv;
const daysFlagIndex = rest.indexOf('--days');
const days = daysFlagIndex >= 0 ? Number(rest[daysFlagIndex + 1]) : null;

switch (cmd) {
  case 'generate': await generate(arg, days); break;
  case 'list': await list(); break;
  case 'revoke': await revoke(arg); break;
  default: usage();
}
