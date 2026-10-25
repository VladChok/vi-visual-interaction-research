// STAGING ONLY (P2.5-S0.4) — the one supported way to deploy VI Private
// Access to its isolated Cloudflare staging. It never deploys the root
// (production) configuration and never passes anything through to Wrangler:
//
//   node scripts/deploy-staging.mjs <gateway|admin>              preflight only
//   node scripts/deploy-staging.mjs <gateway|admin> --dry-run    preflight + local `wrangler deploy --dry-run`
//   node scripts/deploy-staging.mjs <gateway|admin> --deploy --confirm=<staging worker name>
//
// The preflight checks the RAW config file and Wrangler's own RESOLVED view of
// `--env staging` (unstable_readConfig) against a fixed expectation: Worker
// name, workers.dev on / Version URLs off, no routes, isolated Durable Object
// bindings (the Admin's ACCESS_USER only on the staging gateway), rate-limit
// namespaces 2001–2003, production guards and Cloudflare Access mode on, no
// dev-token, no secret written as a var, no other bindings. Any mismatch is a
// STOP: nothing runs. `--deploy` additionally needs the exact staging Worker
// name typed in --confirm, runs a dry-run first, and only then deploys with
// an explicit --config, `--env staging` and CLOUDFLARE_ENV=staging.
//
// Secrets are never read, written or printed here. They are set separately,
// by the OWNER, after the first deploy (docs/private-access-v2.md, "P2.5-S0.4").
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const STAGING_ENV = 'staging';
const STAGING_GATEWAY = 'vi-atlas-access-v2-staging';

export const TARGETS = {
  gateway: {
    configFile: 'wrangler.v2.jsonc',
    name: STAGING_GATEWAY,
    productionName: 'vi-atlas-access-v2',
    durableObjects: [{ name: 'ACCESS_USER', class_name: 'AccessUser' }],
    ratelimits: [{ name: 'LOGIN_RATE_LIMITER', namespace_id: '2001', simple: { limit: 10, period: 60 } }],
    vars: { GATEWAY_ENV: 'production', GATEWAY_RATE_LIMIT_MODE: 'enforced' },
    // Session TTLs may become explicit vars once the OWNER decides them.
    optionalVars: ['SESSION_IDLE_TTL_SECONDS', 'SESSION_ABSOLUTE_TTL_SECONDS'],
    assets: true,
    secrets: ['ROUTING_SECRET', 'RATE_LIMIT_IP_SALT'],
    dryRunMustShow: ['env.ACCESS_USER (AccessUser)', 'env.ASSETS', 'env.LOGIN_RATE_LIMITER'],
  },
  admin: {
    configFile: 'wrangler.admin.jsonc',
    name: 'vi-atlas-access-admin-staging',
    productionName: 'vi-atlas-access-admin',
    durableObjects: [
      { name: 'ACCESS_REGISTRY', class_name: 'AccessRegistry' },
      { name: 'ACCESS_USER', class_name: 'AccessUser', script_name: STAGING_GATEWAY },
    ],
    ratelimits: [
      { name: 'ADMIN_AUTH_RATE_LIMITER', namespace_id: '2002', simple: { limit: 30, period: 60 } },
      { name: 'ADMIN_MUTATION_RATE_LIMITER', namespace_id: '2003', simple: { limit: 20, period: 60 } },
    ],
    vars: { ADMIN_ENV: 'production', ADMIN_AUTH_MODE: 'cloudflare-access', ADMIN_RATE_LIMIT_MODE: 'enforced' },
    optionalVars: [],
    assets: false,
    secrets: ['RATE_LIMIT_IP_SALT', 'ADMIN_ACCESS_TEAM_DOMAIN', 'ADMIN_ACCESS_AUD', 'ADMIN_ACCESS_SERVICE_CLIENT_ID'],
    dryRunMustShow: [`env.ACCESS_USER (AccessUser, defined in ${STAGING_GATEWAY})`, 'env.ACCESS_REGISTRY (AccessRegistry)'],
  },
};

const PRODUCTION_NAMES = new Set(Object.values(TARGETS).map(t => t.productionName));
// Never a plain var: secrets, the Access identifiers (set as secrets) and the dev token.
const NEVER_VARS = new Set(['ROUTING_SECRET', 'RATE_LIMIT_IP_SALT', 'ADMIN_DEV_TOKEN', 'ADMIN_ACCESS_TEAM_DOMAIN', 'ADMIN_ACCESS_AUD', 'ADMIN_ACCESS_SERVICE_CLIENT_ID']);
// Binding kinds staging has no use for; any of them appearing is unexpected.
const OTHER_BINDINGS = [
  'kv_namespaces', 'r2_buckets', 'd1_databases', 'services', 'vectorize', 'hyperdrive', 'analytics_engine_datasets',
  'mtls_certificates', 'workflows', 'dispatch_namespaces', 'send_email', 'pipelines', 'secrets_store_secrets',
  'unsafe_hello_world', 'ai', 'browser', 'images', 'version_metadata',
];

export function readJsonc(text) {
  return JSON.parse(text.replace(/^\s*\/\/.*$/gm, ''));
}

const sortByName = (list) => [...list].sort((a, b) => a.name.localeCompare(b.name));
const doShape = (b) => ({
  name: b.name,
  class_name: b.class_name,
  ...(b.script_name !== undefined ? { script_name: b.script_name } : {}),
  ...(b.environment !== undefined ? { environment: b.environment } : {}),
});
const rlShape = (r) => ({ name: r.name, namespace_id: r.namespace_id, simple: { limit: r.simple?.limit, period: r.simple?.period } });
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function isPresent(value) {
  if (value === undefined || value === null) return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'object') return Object.keys(value).length > 0;
  return true;
}

// Returns { ok, target, name, problems }. `readConfig` defaults to Wrangler's
// own resolver; nothing here touches the network or any credential.
export async function preflight({ target, configPath, env = STAGING_ENV, cloudflareEnv = process.env.CLOUDFLARE_ENV, readConfig } = {}) {
  const problems = [];
  const stop = (message) => problems.push(message);
  const spec = TARGETS[target];
  if (!spec) return { ok: false, target, problems: [`unknown target "${target}" (expected gateway or admin)`] };

  if (env !== STAGING_ENV) stop(`environment must be exactly "${STAGING_ENV}", got "${env}"`);
  if (cloudflareEnv !== undefined && cloudflareEnv !== '' && cloudflareEnv !== STAGING_ENV) {
    stop(`CLOUDFLARE_ENV is "${cloudflareEnv}"; only "${STAGING_ENV}" (or unset) is allowed`);
  }
  if (problems.length) return { ok: false, target, problems };

  let raw;
  try {
    raw = readJsonc(fs.readFileSync(configPath, 'utf8'));
  } catch {
    return { ok: false, target, problems: [`cannot read config ${configPath}`] };
  }
  if (!raw.env || typeof raw.env[STAGING_ENV] !== 'object') {
    return { ok: false, target, problems: [`no env.${STAGING_ENV} section: the root (production) config would be deployed`] };
  }
  for (const key of ['routes', 'route']) {
    if (isPresent(raw[key])) stop(`top-level ${key} present: it would be inherited by staging`);
    if (isPresent(raw.env[STAGING_ENV][key])) stop(`env.${STAGING_ENV}.${key} present: no routes or Custom Domains are expected`);
  }

  let config;
  try {
    readConfig ??= (await import('wrangler')).unstable_readConfig;
    config = readConfig({ config: configPath, env: STAGING_ENV }, { hideWarnings: true });
  } catch (err) {
    return { ok: false, target, problems: [...problems, `Wrangler could not resolve --env ${STAGING_ENV}: ${String(err?.message ?? err).split('\n')[0]}`] };
  }

  if (config.targetEnvironment !== STAGING_ENV) stop(`resolved environment is "${config.targetEnvironment}", not "${STAGING_ENV}"`);
  if (config.name !== spec.name) stop(`Worker name is "${config.name}", expected "${spec.name}"`);
  if (!String(config.name).endsWith('-staging')) stop(`Worker name "${config.name}" does not end with -staging`);
  if (config.name === config.topLevelName || PRODUCTION_NAMES.has(config.name)) stop(`Worker name "${config.name}" is a production name`);
  if (config.workers_dev !== true) stop('workers_dev must be true for staging (the only entry point)');
  if (config.preview_urls !== false) stop('preview_urls must be false (Version URLs off)');
  if (isPresent(config.routes) || isPresent(config.route)) stop('resolved config has routes: none are expected');

  const bindings = config.durable_objects?.bindings ?? [];
  for (const binding of bindings) {
    if (binding.script_name !== undefined && PRODUCTION_NAMES.has(binding.script_name)) {
      stop(`${binding.name}.script_name points at production Worker "${binding.script_name}"`);
    } else if (binding.script_name !== undefined && binding.script_name !== STAGING_GATEWAY) {
      stop(`${binding.name}.script_name is "${binding.script_name}", expected "${STAGING_GATEWAY}"`);
    }
    if (binding.environment !== undefined) stop(`${binding.name} uses a legacy "environment" field`);
  }
  if (!same(sortByName(bindings.map(doShape)), sortByName(spec.durableObjects))) {
    stop(`Durable Object bindings differ from the isolated staging set: ${JSON.stringify(bindings.map(doShape))}`);
  }

  const limits = config.ratelimits ?? [];
  for (const expected of spec.ratelimits) {
    if (!limits.some(r => r.name === expected.name)) stop(`rate limiter ${expected.name} is missing`);
  }
  if (!same(sortByName(limits.map(rlShape)), sortByName(spec.ratelimits))) {
    stop(`rate limiters differ from the staging set (namespaces ${spec.ratelimits.map(r => r.namespace_id).join(', ')}): ${JSON.stringify(limits.map(rlShape))}`);
  }

  const vars = config.vars ?? {};
  if (vars.ADMIN_AUTH_MODE === 'dev-token' || 'ADMIN_DEV_TOKEN' in vars) stop('dev-token configuration found: never allowed in staging');
  if ((config.secrets?.required ?? []).includes('ADMIN_DEV_TOKEN')) stop('ADMIN_DEV_TOKEN listed in secrets.required');
  for (const [key, value] of Object.entries(spec.vars)) {
    if (vars[key] !== value) stop(`var ${key} must be "${value}", got ${JSON.stringify(vars[key])}`);
  }
  for (const key of Object.keys(vars)) {
    if (NEVER_VARS.has(key)) stop(`${key} must never be a plain var (secret or Access identifier)`);
    else if (!(key in spec.vars) && !spec.optionalVars.includes(key)) stop(`unexpected var ${key}`);
  }
  for (const key of config.secrets?.required ?? []) {
    if (!spec.secrets.includes(key)) stop(`unexpected required secret ${key}`);
  }

  if (spec.assets) {
    const assets = config.assets;
    if (!assets || assets.binding !== 'ASSETS' || assets.run_worker_first !== true || path.basename(String(assets.directory)) !== '.site-dist') {
      stop('Static Assets must be .site-dist via ASSETS with run_worker_first: true');
    }
  } else if (isPresent(config.assets)) {
    stop('this Worker must not serve Static Assets');
  }

  for (const key of OTHER_BINDINGS) {
    if (isPresent(config[key])) stop(`unexpected ${key} binding`);
  }
  if (isPresent(config.queues?.producers) || isPresent(config.queues?.consumers)) stop('unexpected queues');
  if (isPresent(config.triggers?.crons)) stop('unexpected cron triggers');

  return { ok: problems.length === 0, target, name: config.name, problems };
}

// The only Wrangler invocations this wrapper ever makes.
export function buildWranglerArgs(target, mode, { configPath = path.join(root, TARGETS[target].configFile), outdir } = {}) {
  const base = ['deploy', '--config', configPath, '--env', STAGING_ENV];
  if (mode === 'dry-run') return [...base, '--dry-run', '--outdir', outdir];
  if (mode === 'deploy') return base;
  throw new Error(`unknown mode ${mode}`);
}

// Strict argv parsing: a target plus nothing, --dry-run, or --deploy with the
// exact staging Worker name confirmed. Anything else is refused.
export function parseArgs(argv) {
  const [target, ...rest] = argv;
  const spec = TARGETS[target];
  if (!spec) return { error: 'first argument must be gateway or admin' };
  if (rest.length === 0) return { target, mode: 'preflight' };
  if (rest.length === 1 && rest[0] === '--dry-run') return { target, mode: 'dry-run' };
  if (rest.includes('--deploy')) {
    const confirm = rest.find(arg => arg.startsWith('--confirm='));
    if (rest.length !== 2 || !confirm) return { error: '--deploy needs exactly --confirm=<staging worker name> and nothing else' };
    if (confirm.slice('--confirm='.length) !== spec.name) return { error: `--confirm must be exactly ${spec.name}` };
    return { target, mode: 'deploy' };
  }
  return { error: `unsupported arguments: ${rest.join(' ')} (nothing is passed through to Wrangler)` };
}

export function checkDryRunOutput(target, output) {
  return TARGETS[target].dryRunMustShow.filter(line => !output.includes(line));
}

function runWrangler(args) {
  const bin = path.join(root, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  const result = spawnSync(process.execPath, [bin, ...args], {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, CLOUDFLARE_ENV: STAGING_ENV, WRANGLER_SEND_METRICS: 'false' },
  });
  const output = `${result.stdout ?? ''}${result.stderr ?? ''}`;
  process.stdout.write(output);
  return { status: result.status, output };
}

async function main() {
  const usage = 'Usage: node scripts/deploy-staging.mjs <gateway|admin> [--dry-run | --deploy --confirm=<staging worker name>]';
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.error) {
    console.error(`STOP: ${parsed.error}\n${usage}`);
    process.exit(2);
  }
  const { target, mode } = parsed;
  const spec = TARGETS[target];
  const configPath = path.join(root, spec.configFile);

  const result = await preflight({ target, configPath });
  if (!result.ok) {
    console.error(`STOP: ${target} staging preflight failed:`);
    for (const problem of result.problems) console.error(`  - ${problem}`);
    process.exit(1);
  }
  console.log(`PASS: ${target} preflight — ${result.name} (--env ${STAGING_ENV}, ${spec.configFile})`);
  if (mode === 'preflight') return;

  if (spec.assets) execFileSync(process.execPath, ['scripts/build-site.mjs'], { cwd: root, stdio: 'inherit' });
  const outdir = fs.mkdtempSync(path.join(os.tmpdir(), `vi-staging-${target}-`));
  const dryRun = runWrangler(buildWranglerArgs(target, 'dry-run', { configPath, outdir }));
  const missing = checkDryRunOutput(target, dryRun.output);
  if (dryRun.status !== 0 || missing.length) {
    console.error(`STOP: dry-run failed${missing.length ? `; missing in output: ${missing.join(', ')}` : ''}`);
    process.exit(1);
  }
  console.log(`PASS: ${target} dry-run (bundle in ${outdir}; nothing uploaded)`);
  if (mode === 'dry-run') return;

  if (target === 'admin') console.log(`Reminder: ${STAGING_GATEWAY} must already be deployed, and the Access application must already protect the Admin hostname.`);
  const deployed = runWrangler(buildWranglerArgs(target, 'deploy', { configPath }));
  if (deployed.status !== 0) {
    console.error('STOP: wrangler deploy failed');
    process.exit(1);
  }
  console.log(`DEPLOYED: ${spec.name} (--env ${STAGING_ENV}). Secrets are not set by this script.`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
