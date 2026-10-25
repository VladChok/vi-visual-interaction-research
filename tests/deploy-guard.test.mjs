// P2.5-S0.4 — scripts/deploy-staging.mjs, the staging deploy guard. Every
// case runs the real preflight (Wrangler's own config resolver included)
// against the real configs or a mutated copy in a temp directory. Nothing is
// deployed: the CLI cases below only ever reach argument parsing or the
// preflight, and none of them carries a valid --deploy confirmation.
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { TARGETS, buildWranglerArgs, checkDryRunOutput, parseArgs, preflight, readJsonc } from '../scripts/deploy-staging.mjs';

process.env.WRANGLER_SEND_METRICS = 'false';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vi-deploy-guard-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const realConfig = (target) => path.join(root, TARGETS[target].configFile);

// A mutated copy of a real config, with `main` and assets made absolute so it
// resolves the same from the temp directory.
let copies = 0;
function mutated(target, mutate) {
  const config = readJsonc(fs.readFileSync(realConfig(target), 'utf8'));
  config.main = path.join(root, config.main);
  if (config.assets) config.assets.directory = path.join(root, config.assets.directory);
  mutate(config, config.env?.staging);
  const file = path.join(tmp, `${target}-${++copies}.json`);
  fs.writeFileSync(file, JSON.stringify(config, null, 2));
  return file;
}

async function stops(target, configPath, options = {}) {
  const result = await preflight({ target, configPath, cloudflareEnv: undefined, ...options });
  assert.equal(result.ok, false, 'must STOP');
  return result.problems.join('\n');
}

test('P2.5-S0.4 guard 1. the real staging configs pass the preflight', async () => {
  for (const target of ['gateway', 'admin']) {
    const result = await preflight({ target, configPath: realConfig(target), cloudflareEnv: undefined });
    assert.deepEqual(result.problems, [], target);
    assert.equal(result.ok, true);
    assert.equal(result.name, TARGETS[target].name);
  }
  assert.equal((await preflight({ target: 'gateway', configPath: realConfig('gateway'), cloudflareEnv: 'staging' })).ok, true, 'CLOUDFLARE_ENV=staging is fine');
});

test('P2.5-S0.4 guard 2. a wrong or production Worker name STOPs', async () => {
  assert.match(await stops('gateway', mutated('gateway', (_, s) => { s.name = 'vi-atlas-access-v2-stage'; })), /Worker name/);
  assert.match(await stops('gateway', mutated('gateway', (_, s) => { s.name = 'vi-atlas-access-v2'; })), /production name/);
  // Ends with -staging but is not the expected Worker: still a STOP.
  assert.match(await stops('admin', mutated('admin', (_, s) => { s.name = 'some-other-worker-staging'; })), /expected "vi-atlas-access-admin-staging"/);
  // Without an explicit name Wrangler derives <root>-staging; the guard
  // judges the resolved name, so that exact derivation passes.
  const derived = await preflight({ target: 'admin', configPath: mutated('admin', (_, s) => { delete s.name; }), cloudflareEnv: undefined });
  assert.equal(derived.ok, true);
  assert.equal(derived.name, 'vi-atlas-access-admin-staging');
});

test('P2.5-S0.4 guard 3. an Admin ACCESS_USER pointing at the production gateway STOPs', async () => {
  const toProduction = mutated('admin', (_, s) => {
    s.durable_objects.bindings.find(b => b.name === 'ACCESS_USER').script_name = 'vi-atlas-access-v2';
  });
  assert.match(await stops('admin', toProduction), /points at production Worker "vi-atlas-access-v2"/);

  const legacyEnv = mutated('admin', (_, s) => {
    Object.assign(s.durable_objects.bindings.find(b => b.name === 'ACCESS_USER'), { script_name: 'vi-atlas-access-v2', environment: 'staging' });
  });
  assert.match(await stops('admin', legacyEnv), /legacy "environment"/);

  const missingBindings = mutated('admin', (_, s) => { delete s.durable_objects; });
  assert.match(await stops('admin', missingBindings), /Durable Object bindings differ/);
});

test('P2.5-S0.4 guard 4. any environment other than staging STOPs, including via CLOUDFLARE_ENV', async () => {
  for (const env of ['production', '', undefined, 'Staging']) {
    if (env === undefined) continue; // undefined means the default, staging
    assert.match(await stops('gateway', realConfig('gateway'), { env }), /environment must be exactly "staging"/);
  }
  assert.match(await stops('admin', realConfig('admin'), { cloudflareEnv: 'production' }), /CLOUDFLARE_ENV is "production"/);
  assert.match(await stops('gateway', realConfig('gateway'), { target: 'production' }), /unknown target/);
});

test('P2.5-S0.4 guard 5. a missing or re-namespaced rate limiter STOPs', async () => {
  assert.match(await stops('gateway', mutated('gateway', (_, s) => { s.ratelimits = []; })), /rate limiter LOGIN_RATE_LIMITER is missing/);
  assert.match(await stops('admin', mutated('admin', (_, s) => { s.ratelimits.pop(); })), /ADMIN_MUTATION_RATE_LIMITER is missing/);
  assert.match(await stops('admin', mutated('admin', (_, s) => { s.ratelimits[0].namespace_id = '1002'; })), /rate limiters differ/);
});

test('P2.5-S0.4 guard 6. an unexpected route or Custom Domain STOPs, in staging or inherited from the root', async () => {
  const stagingRoute = mutated('gateway', (_, s) => { s.routes = [{ pattern: 'atlas-staging.example.test', custom_domain: true }]; });
  assert.match(await stops('gateway', stagingRoute), /env\.staging\.routes present/);
  const inheritedRoute = mutated('admin', (c) => { c.routes = ['admin.example.test/*']; });
  assert.match(await stops('admin', inheritedRoute), /top-level routes present/);
  const singleRoute = mutated('gateway', (_, s) => { s.route = 'atlas.example.test/*'; });
  assert.match(await stops('gateway', singleRoute), /route present/);
});

test('P2.5-S0.4 guard 7. the root (production) config STOPs: no env.staging means nothing to deploy', async () => {
  for (const target of ['gateway', 'admin']) {
    assert.match(await stops(target, mutated(target, (c) => { delete c.env; })), /no env\.staging section/);
  }
  const closed = mutated('gateway', (_, s) => { s.workers_dev = false; });
  assert.match(await stops('gateway', closed), /workers_dev must be true/);
  const previews = mutated('admin', (_, s) => { s.preview_urls = true; });
  assert.match(await stops('admin', previews), /preview_urls must be false/);
});

test('P2.5-S0.4 guard 8. any dev-token configuration STOPs, and so does a secret written as a var', async () => {
  const devMode = mutated('admin', (_, s) => { s.vars.ADMIN_AUTH_MODE = 'dev-token'; });
  assert.match(await stops('admin', devMode), /dev-token configuration found/);
  const devVar = mutated('admin', (_, s) => { s.vars.ADMIN_DEV_TOKEN = 'x'.repeat(40); });
  assert.match(await stops('admin', devVar), /dev-token configuration found/);
  const required = mutated('admin', (_, s) => { s.secrets = { required: ['ADMIN_DEV_TOKEN'] }; });
  assert.match(await stops('admin', required), /ADMIN_DEV_TOKEN listed in secrets.required/);
  const notProduction = mutated('admin', (_, s) => { s.vars.ADMIN_ENV = 'staging'; });
  assert.match(await stops('admin', notProduction), /var ADMIN_ENV must be "production"/);
  const secretVar = mutated('gateway', (_, s) => { s.vars.ROUTING_SECRET = 'x'.repeat(40); });
  assert.match(await stops('gateway', secretVar), /ROUTING_SECRET must never be a plain var/);
  const accessVar = mutated('admin', (_, s) => { s.vars.ADMIN_ACCESS_AUD = 'a'.repeat(64); });
  assert.match(await stops('admin', accessVar), /ADMIN_ACCESS_AUD must never be a plain var/);
});

test('P2.5-S0.4 guard: assets must stay behind the Worker; no unexpected bindings', async () => {
  const assetsFirst = mutated('gateway', (c) => { c.assets.run_worker_first = false; });
  assert.match(await stops('gateway', assetsFirst), /run_worker_first/);
  const kv = mutated('gateway', (_, s) => { s.kv_namespaces = [{ binding: 'KV', id: '0'.repeat(32) }]; });
  assert.match(await stops('gateway', kv), /unexpected kv_namespaces binding/);
});

test('P2.5-S0.4 guard: CLI arguments are strict and nothing is passed through to Wrangler', () => {
  assert.deepEqual(parseArgs(['gateway']), { target: 'gateway', mode: 'preflight' });
  assert.deepEqual(parseArgs(['admin', '--dry-run']), { target: 'admin', mode: 'dry-run' });
  assert.deepEqual(parseArgs(['admin', '--deploy', '--confirm=vi-atlas-access-admin-staging']), { target: 'admin', mode: 'deploy' });
  for (const argv of [
    [], ['production'], ['gateway', '--env', 'production'], ['gateway', '--dry-run', '--x'],
    ['admin', '--deploy'], ['admin', '--deploy', '--confirm=vi-atlas-access-admin'],
    ['gateway', '--deploy', '--confirm=vi-atlas-access-admin-staging'],
    ['gateway', '--deploy', '--confirm=vi-atlas-access-v2-staging', '--dry-run'],
  ]) {
    assert.ok(parseArgs(argv).error, `refused: ${argv.join(' ')}`);
  }

  for (const target of ['gateway', 'admin']) {
    const config = realConfig(target);
    assert.deepEqual(buildWranglerArgs(target, 'deploy'), ['deploy', '--config', config, '--env', 'staging']);
    assert.deepEqual(buildWranglerArgs(target, 'dry-run', { outdir: 'OUT' }), ['deploy', '--config', config, '--env', 'staging', '--dry-run', '--outdir', 'OUT']);
  }
  assert.throws(() => buildWranglerArgs('gateway', 'versions-upload'));

  assert.deepEqual(checkDryRunOutput('admin', 'env.ACCESS_REGISTRY (AccessRegistry)\nenv.ACCESS_USER (AccessUser, defined in vi-atlas-access-v2-staging)'), []);
  assert.deepEqual(checkDryRunOutput('admin', 'env.ACCESS_REGISTRY (AccessRegistry)\nenv.ACCESS_USER (AccessUser, defined in vi-atlas-access-v2)'), ['env.ACCESS_USER (AccessUser, defined in vi-atlas-access-v2-staging)']);
});

test('P2.5-S0.4 guard: the CLI exits non-zero on a refused argument or a failed preflight, before any Wrangler call', () => {
  const run = (args, env = {}) => spawnSync(process.execPath, [path.join(root, 'scripts', 'deploy-staging.mjs'), ...args], {
    cwd: root, encoding: 'utf8', env: { ...process.env, WRANGLER_SEND_METRICS: 'false', ...env },
  });
  const refused = run(['admin', '--deploy', '--confirm=vi-atlas-access-admin']);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /STOP: --confirm must be exactly vi-atlas-access-admin-staging/);

  const wrongEnv = run(['gateway'], { CLOUDFLARE_ENV: 'production' });
  assert.equal(wrongEnv.status, 1);
  assert.match(wrongEnv.stderr, /STOP: gateway staging preflight failed/);
  assert.doesNotMatch(wrongEnv.stdout + wrongEnv.stderr, /wrangler 4\./, 'Wrangler was never started');

  const ok = run(['admin'], { CLOUDFLARE_ENV: '' });
  assert.equal(ok.status, 0);
  assert.match(ok.stdout, /PASS: admin preflight — vi-atlas-access-admin-staging/);
});
