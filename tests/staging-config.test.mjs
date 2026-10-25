// P2.5-S0.1 — the `env.staging` sections of wrangler.v2.jsonc and
// wrangler.admin.jsonc. Static checks only: no wrangler harness, no
// network, nothing deployed. What is under test is that staging is a
// separate pair of Workers whose Durable Objects, rate-limit counters and
// vars can never reach production's.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function readJsonc(relPath) {
  const raw = fs.readFileSync(path.join(root, relPath), 'utf8');
  return { raw, config: JSON.parse(raw.replace(/^\s*\/\/.*$/gm, '')) };
}

const gateway = readJsonc('wrangler.v2.jsonc');
const admin = readJsonc('wrangler.admin.jsonc');
const gatewayStaging = gateway.config.env?.staging;
const adminStaging = admin.config.env?.staging;

const SECRET_NAMES = ['ROUTING_SECRET', 'RATE_LIMIT_IP_SALT', 'ADMIN_DEV_TOKEN', 'CF-Access-Client-Secret', 'CF_ACCESS_CLIENT_SECRET'];
const DEPLOY_TARGET_KEYS = ['account_id', 'routes', 'route'];

test('P2.5-S0.1 both configs define env.staging and no other environment', () => {
  assert.ok(gatewayStaging, 'wrangler.v2.jsonc env.staging');
  assert.ok(adminStaging, 'wrangler.admin.jsonc env.staging');
  assert.deepEqual(Object.keys(gateway.config.env), ['staging']);
  assert.deepEqual(Object.keys(admin.config.env), ['staging']);
});

test('P2.5-S0.1 staging Worker names are separate from production and from each other', () => {
  assert.equal(gatewayStaging.name, 'vi-atlas-access-v2-staging');
  assert.equal(adminStaging.name, 'vi-atlas-access-admin-staging');
  assert.notEqual(gatewayStaging.name, gateway.config.name);
  assert.notEqual(adminStaging.name, admin.config.name);
  assert.equal(gateway.config.name, 'vi-atlas-access-v2', 'production names unchanged');
  assert.equal(admin.config.name, 'vi-atlas-access-admin', 'production names unchanged');
});

test('P2.5-S0.1 critical: staging Admin binds only the STAGING gateway AccessUser; staging DOs own their storage', () => {
  const adminBindings = adminStaging.durable_objects.bindings;
  assert.deepEqual(adminBindings.map(b => b.name).sort(), ['ACCESS_REGISTRY', 'ACCESS_USER']);

  const accessUser = adminBindings.find(b => b.name === 'ACCESS_USER');
  assert.equal(accessUser.class_name, 'AccessUser');
  assert.equal(accessUser.script_name, gatewayStaging.name, 'must point at the staging gateway Worker');
  assert.notEqual(accessUser.script_name, gateway.config.name, 'never the production gateway');
  assert.ok(!('environment' in accessUser), 'full Worker name, no legacy service-environment field');

  const registry = adminBindings.find(b => b.name === 'ACCESS_REGISTRY');
  assert.deepEqual(registry, { name: 'ACCESS_REGISTRY', class_name: 'AccessRegistry' }, 'registry lives in the staging Admin Worker itself');

  assert.deepEqual(gatewayStaging.durable_objects.bindings, [{ name: 'ACCESS_USER', class_name: 'AccessUser' }], 'AccessUser lives in the staging gateway itself');

  // The SQLite classes come from the inherited top-level `exports`; an
  // environment must not silently redefine or drop them.
  assert.ok(!('exports' in gatewayStaging) && !('migrations' in gatewayStaging));
  assert.ok(!('exports' in adminStaging) && !('migrations' in adminStaging));
  assert.deepEqual(gateway.config.exports.AccessUser, { type: 'durable-object', storage: 'sqlite' });
  assert.deepEqual(admin.config.exports.AccessRegistry, { type: 'durable-object', storage: 'sqlite' });
});

test('P2.5-S0.1 staging inherits Static Assets with the Worker first for every request', () => {
  assert.ok(!('assets' in gatewayStaging), 'assets are inherited unchanged, never overridden per environment');
  assert.ok(!('main' in gatewayStaging) && !('main' in adminStaging));
  assert.equal(gateway.config.assets.run_worker_first, true);
  assert.ok(!('assets' in admin.config) && !('assets' in adminStaging), 'the Admin Worker serves no assets');
});

test('P2.5-S0.1 staging rate limits: own namespaces, same limits as production', () => {
  const prod = [...gateway.config.ratelimits, ...admin.config.ratelimits];
  const staging = [...gatewayStaging.ratelimits, ...adminStaging.ratelimits];
  assert.deepEqual(staging.map(r => r.name).sort(), prod.map(r => r.name).sort());

  const prodIds = new Set(prod.map(r => r.namespace_id));
  const stagingIds = staging.map(r => r.namespace_id);
  assert.equal(new Set(stagingIds).size, stagingIds.length, 'unique within staging');
  for (const id of stagingIds) {
    assert.match(id, /^[1-9]\d*$/, 'a positive integer string');
    assert.ok(!prodIds.has(id), `staging namespace ${id} must not share counters with production`);
  }
  for (const binding of staging) {
    const match = prod.find(r => r.name === binding.name);
    assert.deepEqual(binding.simple, match.simple, `${binding.name} keeps the production limit/period`);
  }
});

test('P2.5-S0.1 staging runs the production guards and Cloudflare Access, never dev-token', () => {
  assert.deepEqual(gatewayStaging.vars, { GATEWAY_ENV: 'production', GATEWAY_RATE_LIMIT_MODE: 'enforced' });
  assert.deepEqual(adminStaging.vars, { ADMIN_ENV: 'production', ADMIN_AUTH_MODE: 'cloudflare-access', ADMIN_RATE_LIMIT_MODE: 'enforced' });
});

test('P2.5-S0.1 validation 1. every var the production guards read is explicit in staging; Access identifiers are absent, never placeholders', () => {
  for (const name of ['GATEWAY_ENV', 'GATEWAY_RATE_LIMIT_MODE']) assert.equal(typeof gatewayStaging.vars[name], 'string', name);
  for (const name of ['ADMIN_ENV', 'ADMIN_AUTH_MODE', 'ADMIN_RATE_LIMIT_MODE']) assert.equal(typeof adminStaging.vars[name], 'string', name);
  // Unset until the staging Access application and service token exist:
  // cloudflare-access mode then fails closed (tests/staging-runtime.test.mjs).
  for (const name of ['ADMIN_ACCESS_TEAM_DOMAIN', 'ADMIN_ACCESS_AUD', 'ADMIN_ACCESS_SERVICE_CLIENT_ID']) {
    assert.ok(!(name in adminStaging.vars), `${name} is not guessed`);
  }
  assert.ok(!/<owner-domain>|example\.(com|org)|cloudflareaccess\.com/.test(JSON.stringify([gatewayStaging, adminStaging])), 'no invented hostname or team domain in config');
});

test('P2.5-S0.1 validation 2. every production DO binding is restated in staging, none inherited and none pointing at a production Worker', () => {
  for (const [prod, staging] of [[gateway.config, gatewayStaging], [admin.config, adminStaging]]) {
    assert.deepEqual(
      staging.durable_objects.bindings.map(b => b.name).sort(),
      prod.durable_objects.bindings.map(b => b.name).sort(),
      'same binding names, declared again for the environment',
    );
    for (const binding of staging.durable_objects.bindings) {
      if (binding.script_name) assert.match(binding.script_name, /-staging$/, `${binding.name} targets a staging Worker`);
      assert.ok(![gateway.config.name, admin.config.name].includes(binding.script_name), `${binding.name} never targets production`);
    }
  }
});

test('P2.5-S0.1 validation 9. staging uses the Durable Object store, never the local JSON store', () => {
  const gatewaySource = fs.readFileSync(path.join(root, 'worker', 'v2', 'gateway.mjs'), 'utf8');
  assert.match(gatewaySource, /from '\.\/doStore\.mjs'/);
  assert.doesNotMatch(gatewaySource, /from '\.\/store\.mjs'|from 'node:fs'|\.local-dev/);
  const keys = JSON.stringify([gatewayStaging, adminStaging]);
  assert.doesNotMatch(keys, /MANAGER_BACKEND|STORE_PATH|\.local-dev|kv_namespaces|d1_databases|r2_buckets/);
  assert.ok(!gateway.config.assets.directory.includes('.local-dev'));
});

test('P2.5-S0.1 validation 10. the root (production) configuration is unchanged by the staging work', () => {
  assert.equal(gateway.config.name, 'vi-atlas-access-v2');
  assert.equal(admin.config.name, 'vi-atlas-access-admin');
  assert.deepEqual(gateway.config.durable_objects.bindings, [{ name: 'ACCESS_USER', class_name: 'AccessUser' }]);
  assert.deepEqual(admin.config.durable_objects.bindings, [
    { name: 'ACCESS_REGISTRY', class_name: 'AccessRegistry' },
    { name: 'ACCESS_USER', class_name: 'AccessUser', script_name: 'vi-atlas-access-v2' },
  ]);
  assert.deepEqual([...gateway.config.ratelimits, ...admin.config.ratelimits].map(r => r.namespace_id), ['1001', '1002', '1003']);
  for (const config of [gateway.config, admin.config]) {
    assert.equal(config.workers_dev, false);
    assert.equal(config.preview_urls, false);
    assert.ok(!('vars' in config), 'no top-level vars: production vars are not decided yet');
    for (const key of DEPLOY_TARGET_KEYS) assert.ok(!(key in config), `no top-level ${key}`);
  }
});

test('P2.5-S0.4 workers.dev is enabled only in staging; the root (production) config stays closed', () => {
  for (const [file, { config }, env] of [['wrangler.v2.jsonc', gateway, gatewayStaging], ['wrangler.admin.jsonc', admin, adminStaging]]) {
    assert.equal(env.workers_dev, true, `${file}: staging answers on workers.dev`);
    assert.equal(config.workers_dev, false, `${file}: root keeps workers.dev off`);
    assert.equal(env.preview_urls, false, `${file}: staging Version/Preview URLs off`);
    assert.equal(config.preview_urls, false, `${file}: root Version/Preview URLs off`);
  }
});

test('P2.5-S0.1 no deploy target and no secrets in any staging section; Version URLs off', () => {
  for (const [file, env] of [['wrangler.v2.jsonc', gatewayStaging], ['wrangler.admin.jsonc', adminStaging]]) {
    assert.equal(env.preview_urls, false, `${file}: Version/Preview URLs off`);
    for (const key of DEPLOY_TARGET_KEYS) assert.ok(!(key in env), `${file}: no ${key} yet`);
    const serialised = JSON.stringify(env);
    for (const name of SECRET_NAMES) assert.ok(!serialised.includes(name), `${file}: ${name} never in config`);
  }
  for (const { raw } of [gateway, admin]) {
    for (const name of SECRET_NAMES) assert.doesNotMatch(raw, new RegExp(`"${name}"\\s*:`), `${name} is never a config key`);
  }
});
