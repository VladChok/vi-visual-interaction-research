// O1-P01: guest-visible content policy for the Atlas build. Deny by default:
// only files named in site/guest-content-manifest.json with audience "guest"
// may be copied, rendered, linked or indexed. Anything else (including a new
// docs/*.md) stays in the private repository.
import fs from 'node:fs';
import path from 'node:path';

export const MANIFEST = 'site/guest-content-manifest.json';
const AUDIENCES = new Set(['guest', 'private']);
const SAFE_PATH = /^(?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*$/;
const MARKDOWN_ROOTS = ['docs', 'catalog', 'cases', 'assets', 'sources', 'site'];
const RAW_ROOTS = ['data', 'sources', 'schemas', 'assets'];

// Last line of defence on the generated output, independent of the manifest:
// words that belong to the access infrastructure and its reports, never to
// the research. A hit fails the build.
export const OUTPUT_TRIPWIRE = /wrangler|cloudflare|workers\.dev|\.vi-access|rollback-check|deploy-staging|durable object|routing_secret|client[-_ ]secret|owner[-_ ]token|service[-_ ]token|chatgpt-conversation|VI-ATLAS-P2|private-access|access-admin/i;

function fail(message) {
  throw new Error('guest content policy: ' + message);
}

// OWNER review gate. "owner": a borderline decision still waiting for the
// OWNER; it may only be private, never published. "owner-confirmed": the
// OWNER decided, and the manifest must carry the date (ownerConfirmed).
const REVIEWS = new Set(['owner', 'owner-confirmed']);

function isDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(value + 'T00:00:00Z');
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function checkEntries(root, section, entries, manifest) {
  if (!entries || typeof entries !== 'object' || Array.isArray(entries)) fail(`"${section}" must be an object`);
  for (const [file, entry] of Object.entries(entries)) {
    if (!SAFE_PATH.test(file) || file.includes('..')) fail(`${section}: invalid path ${file}`);
    if (!entry || !AUDIENCES.has(entry.audience)) fail(`${section}: ${file} needs audience guest or private`);
    if (typeof entry.reason !== 'string' || !entry.reason.trim()) fail(`${section}: ${file} needs a reason`);
    if ('review' in entry && !REVIEWS.has(entry.review)) fail(`${section}: ${file} has unknown review "${entry.review}" (owner or owner-confirmed)`);
    if (entry.review === 'owner' && entry.audience === 'guest') fail(`${section}: ${file} is pending OWNER review and cannot be guest-visible`);
    if (entry.review === 'owner-confirmed' && !isDate(manifest.ownerConfirmed)) fail(`${section}: ${file} is owner-confirmed but ownerConfirmed is not a valid YYYY-MM-DD date`);
    if ('raw' in entry && typeof entry.raw !== 'boolean') fail(`${section}: ${file} raw must be true or false`);
    if (!fs.existsSync(path.join(root, file))) fail(`${section}: ${file} does not exist`);
  }
}

export function loadGuestPolicy(root, manifestFile = MANIFEST) {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, manifestFile), 'utf8'));
  if (manifest.policy !== 'deny-by-default') fail('policy must be deny-by-default');
  checkEntries(root, 'documents', manifest.documents, manifest);
  checkEntries(root, 'raw', manifest.raw, manifest);
  for (const file of Object.keys(manifest.documents)) if (!file.endsWith('.md')) fail(`documents: ${file} is not Markdown`);
  for (const file of Object.keys(manifest.raw)) if (!/\.(json|csv|txt)$/.test(file)) fail(`raw: ${file} is not JSON, CSV or text`);

  const { registry, audience } = manifest.assets || {};
  if (audience !== 'guest' || manifest.raw[registry]?.audience !== 'private') fail('assets must name a registry that is itself classified private');
  const assets = JSON.parse(fs.readFileSync(path.join(root, registry), 'utf8')).assets.map(a => a.path);
  for (const file of assets) {
    if (!SAFE_PATH.test(file) || !file.startsWith('assets/') || !file.endsWith('.svg')) fail(`assets: ${file} is not an SVG under assets/`);
    if (!fs.existsSync(path.join(root, file))) fail(`assets: ${file} does not exist`);
  }

  const guest = entries => Object.entries(entries).filter(([, e]) => e.audience === 'guest').map(([file]) => file);
  const docs = guest(manifest.documents);
  const raw = guest(manifest.raw);
  const docSet = new Set(docs), rawSet = new Set(raw), assetSet = new Set(assets);
  return {
    manifest,
    docs,
    raw,
    assets,
    // Raw Markdown is published next to the page unless the entry says raw: false.
    rawMarkdown: file => docSet.has(file) && manifest.documents[file].raw !== false,
    // Is this repository path delivered to guests in any form?
    isPublished: file => docSet.has(file) || rawSet.has(file) || assetSet.has(file),
    classify: file => manifest.documents[file] || manifest.raw[file] || null,
  };
}

function walk(root, dir) {
  const full = path.join(root, dir);
  if (!fs.existsSync(full)) return [];
  return fs.readdirSync(full, { withFileTypes: true }).flatMap(f => f.isDirectory() ? walk(root, dir + '/' + f.name) : [dir + '/' + f.name]);
}

// Every file the build could have published before O1-P01: Markdown in the
// content folders and the repository root, and JSON/CSV data. site/content
// is rendered into the module pages, never published as files.
export function candidateInputs(root) {
  const markdown = [...MARKDOWN_ROOTS.flatMap(d => walk(root, d)), ...fs.readdirSync(root)]
    .filter(f => f.endsWith('.md') && !f.startsWith('site/content/'));
  const raw = [...RAW_ROOTS.flatMap(d => walk(root, d)).filter(f => /\.(json|csv)$/.test(f)), 'LICENSE-CODE.txt'];
  return [...new Set([...markdown, ...raw])].sort();
}

// Candidates with no decision in the manifest: excluded, and reported.
export function unclassified(root, policy) {
  return candidateInputs(root).filter(f => !policy.classify(f));
}

// Scan the generated output for infrastructure words; returns [{file, marker}].
export function auditOutput(dir) {
  const hits = [];
  for (const file of walk(dir, '.').map(f => f.slice(2))) {
    const text = fs.readFileSync(path.join(dir, file), 'utf8');
    const m = OUTPUT_TRIPWIRE.exec(file) || OUTPUT_TRIPWIRE.exec(text);
    if (m) hits.push({ file, marker: m[0] });
  }
  return hits;
}
