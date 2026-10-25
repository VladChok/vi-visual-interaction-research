// Static route table: which application, resource and action a request is.
//
// The table is trusted server configuration (schema `ua.routes/2`), compiled
// once. A request contributes only its method and its path; the application,
// the resource template and the action always come from the table. The one
// value taken from the path is the resource id, and only from the single
// `:id` segment of a matching route, under a fixed grammar.
//
// Read/write effect (UA2a-F01): the table classifies every action it routes
// as 'read' or 'write' in its own `effects` list, once per action. The
// effect is never derived from the action's name and never from the request.
// GET and HEAD routes may carry only 'read' actions, POST routes only 'write'
// actions; a table that breaks this, leaves an action unclassified or
// classifies one twice is refused whole.
//
// Everything under PREFIX is protected. A path under it that is not in
// canonical form, or that no route names, is refused; it is never passed on.

export const ROUTES_SCHEMA = 'ua.routes/2';
export const PREFIX = '/apps';
export const MAX_PATH_LENGTH = 512;
export const MAX_ROUTES = 256;
export const MAX_EFFECTS = 256;

const METHODS = new Set(['GET', 'HEAD', 'POST']);
const PARAM = ':id';
const LITERAL = /^[a-z0-9][a-z0-9-]{0,31}$/;
const ID_VALUE = /^[A-Za-z0-9_-]{1,64}$/;
const APPLICATION_ID = /^[a-z][a-z0-9-]{1,31}$/;
const RESOURCE_TEMPLATE = /^([a-z][a-z0-9-]{1,31}):([a-z][a-z0-9-]{0,31})\/(:id|[A-Za-z0-9_-]{1,64})$/;
const ACTION_ID = /^([a-z][a-z0-9-]{1,31})\.([a-z][a-z0-9-]{0,31})\.([a-z][a-z0-9-]{0,31})$/;
const ROUTE_KEYS = ['action', 'application', 'method', 'path', 'resource'];
const EFFECT_KEYS = ['action', 'effect'];
const EFFECTS = new Set(['read', 'write']);
// The one effect each method may carry.
const METHOD_EFFECT = Object.freeze({ GET: 'read', HEAD: 'read', POST: 'write' });
const OBJECT_PROTO = Object.getPrototypeOf({});

export const MATCH = Object.freeze({
  MATCHED: 'matched',
  NOT_PROTECTED: 'not_protected',
  MALFORMED: 'malformed_path',
  NOT_FOUND: 'route_not_found',
  METHOD_NOT_ALLOWED: 'method_not_allowed',
});

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === OBJECT_PROTO || proto === null;
}

// Own enumerable data properties only; accessors make the table invalid.
function dataFields(value, keys) {
  if (!isPlainObject(value)) return null;
  const own = Reflect.ownKeys(value);
  if (own.length !== keys.length) return null;
  const out = Object.create(null);
  for (const key of own) {
    if (typeof key !== 'string' || !keys.includes(key)) return null;
    const desc = Reflect.getOwnPropertyDescriptor(value, key);
    if (!('value' in desc) || !desc.enumerable) return null;
    out[key] = desc.value;
  }
  return out;
}

// The effects list → Map(action → effect), or null with problems recorded.
function compileEffects(list, problems) {
  if (!Array.isArray(list) || list.length > MAX_EFFECTS) {
    problems.push('$.effects: invalid_list');
    return null;
  }
  const out = new Map();
  list.forEach((raw, i) => {
    const where = `$.effects[${i}]`;
    const e = dataFields(raw, EFFECT_KEYS);
    if (e === null) {
      problems.push(`${where}: invalid_effect_entry`);
      return;
    }
    if (typeof e.action !== 'string' || !ACTION_ID.test(e.action)) problems.push(`${where}.action: invalid_action`);
    else if (typeof e.effect !== 'string' || !EFFECTS.has(e.effect)) problems.push(`${where}.effect: invalid_effect`);
    else if (out.has(e.action)) problems.push(`${where}.action: ${out.get(e.action) === e.effect ? 'duplicate_effect' : 'conflicting_effect'}`);
    else out.set(e.action, e.effect);
  });
  return out;
}

function compileRoute(raw, index, effects, problems) {
  const where = `$.routes[${index}]`;
  const r = dataFields(raw, ROUTE_KEYS);
  if (r === null) {
    problems.push(`${where}: invalid_route`);
    return null;
  }
  if (typeof r.method !== 'string' || !METHODS.has(r.method)) problems.push(`${where}.method: unsupported_method`);
  if (typeof r.application !== 'string' || !APPLICATION_ID.test(r.application)) problems.push(`${where}.application: invalid_id`);

  const segments = typeof r.path === 'string' && r.path.startsWith(`${PREFIX}/`) && r.path.length <= MAX_PATH_LENGTH
    ? r.path.slice(1).split('/')
    : null;
  let params = 0;
  if (segments === null || segments.length < 3) {
    problems.push(`${where}.path: invalid_path`);
  } else {
    if (segments[1] !== r.application) problems.push(`${where}.path: application_mismatch`);
    for (const seg of segments) {
      if (seg === PARAM) params++;
      else if (!LITERAL.test(seg)) problems.push(`${where}.path: invalid_segment`);
    }
    if (segments[1] === PARAM || params > 1) problems.push(`${where}.path: invalid_param`);
  }

  const res = typeof r.resource === 'string' ? RESOURCE_TEMPLATE.exec(r.resource) : null;
  if (res === null) problems.push(`${where}.resource: invalid_resource`);
  else {
    if (res[1] !== r.application) problems.push(`${where}.resource: application_mismatch`);
    if ((res[3] === PARAM) !== (params === 1)) problems.push(`${where}.resource: param_mismatch`);
  }
  const act = typeof r.action === 'string' ? ACTION_ID.exec(r.action) : null;
  if (act === null) problems.push(`${where}.action: invalid_action`);
  else if (act[1] !== r.application) problems.push(`${where}.action: application_mismatch`);

  const effect = effects?.get(r.action);
  if (effect === undefined) problems.push(`${where}.action: missing_effect`);
  else if (METHOD_EFFECT[r.method] !== undefined && METHOD_EFFECT[r.method] !== effect) problems.push(`${where}.method: method_effect_mismatch`);

  if (problems.length > 0 || segments === null) return null;
  return Object.freeze({
    method: r.method,
    path: r.path,
    segments: Object.freeze(segments),
    application: r.application,
    resource: r.resource,
    action: r.action,
    effect,
  });
}

// Two routes overlap when some request (method and path) matches both.
function overlaps(a, b) {
  if (a.method !== b.method || a.segments.length !== b.segments.length) return false;
  return a.segments.every((seg, i) => seg === b.segments[i] || seg === PARAM || b.segments[i] === PARAM);
}

// compileRoutes(table) → { ok: true, routes } | { ok: false, problems }.
// A table with any problem is refused whole.
export function compileRoutes(table) {
  const problems = [];
  const root = dataFields(table, ['effects', 'routes', 'schema']);
  if (root === null) return Object.freeze({ ok: false, problems: Object.freeze(['$: invalid_table']) });
  if (root.schema !== ROUTES_SCHEMA) problems.push('$.schema: unsupported_schema');
  if (!Array.isArray(root.routes) || root.routes.length === 0 || root.routes.length > MAX_ROUTES) {
    problems.push('$.routes: invalid_list');
    return Object.freeze({ ok: false, problems: Object.freeze(problems) });
  }
  const effects = compileEffects(root.effects, problems);
  const compiled = [];
  root.routes.forEach((raw, i) => {
    const local = [];
    const route = compileRoute(raw, i, effects, local);
    problems.push(...local);
    if (route !== null) compiled.push(route);
  });
  for (let i = 0; i < compiled.length; i++) {
    for (let j = i + 1; j < compiled.length; j++) {
      if (overlaps(compiled[i], compiled[j])) problems.push(`$.routes: overlapping_routes ${compiled[i].path} ${compiled[j].path}`);
    }
  }
  if (problems.length > 0) return Object.freeze({ ok: false, problems: Object.freeze([...new Set(problems)].sort()) });
  return Object.freeze({ ok: true, routes: Object.freeze(compiled) });
}

// Whether a raw path is in the protected space. Anything another router
// might read as the prefix counts: any case, repeated leading slashes or
// backslashes, percent-escapes (decoded up to four times) and `;` or `\` as
// separators. So `/APPS/x`, `//apps/x`, `/%61pps/x`, `/apps%2Fx` and
// `/apps\x` are protected (and then refused as malformed) rather than waved
// through. `/appstore` and `/apps.json` are not under the prefix.
export function isProtectedPath(rawPath) {
  if (typeof rawPath !== 'string') return true;
  let first = rawPath.replace(/^[/\\]+/, '').split(/[/\\?#;]/, 1)[0];
  for (let i = 0; i < 4; i++) {
    if (first.toLowerCase() === PREFIX.slice(1)) return true;
    if (!first.includes('%')) return false;
    try {
      first = decodeURIComponent(first).replace(/^[/\\]+/, '').split(/[/\\?#;]/, 1)[0];
    } catch {
      return true;
    }
  }
  return true;
}

// A path is canonical when it is exactly what the router compares against:
// no percent-escapes, no dot segments, no empty segments, no trailing slash,
// no backslash, ASCII only, bounded length.
function isCanonical(path) {
  if (path.length > MAX_PATH_LENGTH || !/^[\x21-\x7e]+$/.test(path)) return false;
  if (!path.startsWith('/') || path.endsWith('/')) return false;
  if (/[%\\;]/.test(path)) return false;
  return path.slice(1).split('/').every((seg) => seg !== '' && seg !== '.' && seg !== '..');
}

// match(routes, method, rawPath) for a compiled table. `rawPath` must be the
// request's path exactly as sent (see gate.mjs), without query or fragment.
export function matchRoute(routes, method, rawPath) {
  if (!isProtectedPath(rawPath)) return Object.freeze({ result: MATCH.NOT_PROTECTED });
  if (typeof rawPath !== 'string' || !isCanonical(rawPath)) return Object.freeze({ result: MATCH.MALFORMED });
  const segments = rawPath.slice(1).split('/');
  let pathMatched = false;
  for (const route of routes) {
    if (route.segments.length !== segments.length) continue;
    let id = null;
    let ok = true;
    for (let i = 0; i < segments.length && ok; i++) {
      if (route.segments[i] === PARAM) {
        if (ID_VALUE.test(segments[i])) id = segments[i];
        else ok = false;
      } else if (route.segments[i] !== segments[i]) {
        ok = false;
      }
    }
    if (!ok) continue;
    pathMatched = true;
    if (route.method !== method) continue;
    const resourceId = id === null ? route.resource : route.resource.replace(PARAM, id);
    return Object.freeze({
      result: MATCH.MATCHED,
      route: Object.freeze({ application: route.application, resourceId, action: route.action, effect: route.effect, path: route.path }),
    });
  }
  return Object.freeze({ result: pathMatched ? MATCH.METHOD_NOT_ALLOWED : MATCH.NOT_FOUND });
}
