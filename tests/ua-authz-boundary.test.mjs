// UA-1 — module boundary. ua/authz is a self-contained part: it imports only
// its own files, uses no I/O, clock, randomness, globals or platform APIs,
// and pulls in nothing from Gateway, Admin Worker, Manager, the site,
// scripts, Cloudflare or Minecraft tooling. Static checks over the source.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as api from '../ua/authz/index.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MODULE_DIR = path.join(root, 'ua', 'authz');
const FIXTURE_DIR = path.join(root, 'tests', 'fixtures', 'ua-authz');

const EXPECTED_FILES = ['README.md', 'authorize.mjs', 'contracts.mjs', 'decision.mjs', 'grants.mjs', 'index.mjs', 'policy.mjs', 'reasons.mjs'];
const sources = EXPECTED_FILES.filter((f) => f.endsWith('.mjs'))
  .map((file) => ({ file, code: stripComments(fs.readFileSync(path.join(MODULE_DIR, file), 'utf8')) }));

function* walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(full);
    else if (entry.isFile()) yield full;
  }
}

function stripComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
}

const FORBIDDEN = [
  ['dynamic import', /\bimport\s*\(/],
  ['require', /\brequire\s*\(/],
  ['fetch', /\bfetch\b/],
  ['Date', /\bDate\b/],
  ['Math.random', /\bMath\s*\.\s*random\b/],
  ['crypto', /\bcrypto\b/],
  ['process', /\bprocess\b/],
  ['globalThis', /\bglobalThis\b/],
  ['window', /\bwindow\b/],
  ['setTimeout', /\bsetTimeout\b/],
  ['setInterval', /\bsetInterval\b/],
  ['queueMicrotask', /\bqueueMicrotask\b/],
  ['document', /\bdocument\b/],
  ['localStorage', /\blocalStorage\b/],
  ['eval', /\beval\s*\(/],
  ['Function constructor', /\bFunction\s*\(/],
  ['WebSocket', /\bWebSocket\b/],
  ['XMLHttpRequest', /\bXMLHttpRequest\b/],
  ['console', /\bconsole\b/],
  ['Request/Response', /\b(Request|Response|Headers)\b/],
  ['cloudflare:', /cloudflare:/],
  ['wrangler', /wrangler/i],
  ['jose', /\bjose\b/],
  ['node: builtin', /['"]node:/],
  ['worker/', /worker\//],
  ['manager/', /manager\//],
  ['site/', /\bsite\//],
  ['scripts/', /scripts\//],
  ['minecraft tooling', /\b(rcon|mineflayer|minecraft-protocol|minecraft-server-util|prismarine)\b/i],
  ['cookie or session token', /\b(cookie|jwt|Authorization)\b/i],
  ['identity header', /x-principal|cf-access/i],
  ['env bindings', /\benv\s*\./],
];

test('UA-1 boundary: ua/authz contains exactly the expected files', () => {
  assert.deepEqual(fs.readdirSync(MODULE_DIR).sort(), [...EXPECTED_FILES].sort());
  for (const file of EXPECTED_FILES) assert.ok(fs.statSync(path.join(MODULE_DIR, file)).isFile(), file);
});

test('UA-1 boundary: every import stays inside ua/authz and names an existing sibling', () => {
  const specifier = /\b(?:import|export)\b[^;'"]*?\bfrom\s*['"]([^'"]+)['"]|\bimport\s*['"]([^'"]+)['"]/g;
  for (const { file, code } of sources) {
    for (const m of code.matchAll(specifier)) {
      const spec = m[1] ?? m[2];
      assert.match(spec, /^\.\/[a-z]+\.mjs$/, `${file}: ${spec}`);
      const target = path.resolve(MODULE_DIR, spec);
      assert.equal(path.dirname(target), MODULE_DIR, `${file}: ${spec}`);
      assert.ok(EXPECTED_FILES.includes(path.basename(target)), `${file}: ${spec}`);
    }
  }
});

test('UA-1 boundary: no forbidden API, global, platform or project dependency in the source', () => {
  for (const { file, code } of sources) {
    for (const [name, re] of FORBIDDEN) assert.equal(re.test(code), false, `${file} uses ${name}`);
  }
});

test('UA-1 boundary: no wildcard matching in the module', () => {
  for (const { file, code } of sources) {
    assert.equal(/['"`]\*['"`]/.test(code), false, `${file}: '*' literal`);
    assert.equal(/\.(startsWith|endsWith|includes)\(\s*(resource|action|application|grant)/.test(code), false, `${file}: prefix matching on identifiers`);
    assert.equal(/new RegExp\b/.test(code), false, `${file}: dynamic RegExp`);
  }
});

test('UA-1 boundary: the public API is exactly compilePolicy, authorize, authorizeGrantChange, REASONS', () => {
  assert.deepEqual(Object.keys(api).sort(), ['REASONS', 'authorize', 'authorizeGrantChange', 'compilePolicy']);
  assert.ok(Object.isFrozen(api.REASONS));
  for (const value of Object.values(api.REASONS)) assert.match(value, /^[a-z_]+$/);
});

test('UA-1 boundary: no other project area imports ua/authz yet', () => {
  for (const dir of ['worker', 'manager', 'site', 'scripts']) {
    const full = path.join(root, dir);
    if (!fs.existsSync(full)) continue;
    for (const file of walk(full)) {
      if (!/\.(m?js|ts)$/.test(file)) continue;
      assert.equal(/ua\/authz/.test(fs.readFileSync(file, 'utf8')), false, file);
    }
  }
});

test('UA-1 boundary: fixtures hold no token-like or Access material', () => {
  for (const file of fs.readdirSync(FIXTURE_DIR)) {
    const text = fs.readFileSync(path.join(FIXTURE_DIR, file), 'utf8');
    for (const marker of ['vi2s.', 'vi2.', 'CF-Access', 'Bearer ', 'secret']) {
      assert.equal(text.includes(marker), false, `${file} contains ${marker}`);
    }
  }
});

test('UA-1 boundary: package.json gains no dependency', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.deepEqual(Object.keys(pkg.dependencies ?? {}).sort(), ['jose']);
  assert.deepEqual(Object.keys(pkg.devDependencies ?? {}).sort(), ['wrangler']);
});

test('UA-1 boundary: README states the trust boundary and license status', () => {
  const readme = fs.readFileSync(path.join(MODULE_DIR, 'README.md'), 'utf8');
  for (const statement of [
    'Production caller обязан самостоятельно установить подлинность и актуальность Principal',
    'Revocation и `permissionVersion` проверяются в UA-1 **только относительно переданных snapshot-данных**',
    'Интеграция с живой сессией — задача UA-2',
    'UA-1 не выполняет authentication',
    'Лицензия на `ua/authz/` пока не определена',
  ]) {
    assert.ok(readme.includes(statement), statement);
  }
});
