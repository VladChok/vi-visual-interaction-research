// UA-1 input contracts: identifier grammar and strict readers.
//
// Every caller-supplied object is read through its own data properties only.
// Accessor properties are refused without being called, inherited, symbol
// and non-enumerable keys are refused, and the result is a fresh frozen
// snapshot, so evaluation never touches the caller's object a second time.
// None of the grammars below can express a wildcard: there is no `*`, `?`,
// `..`, whitespace or non-ASCII character in any identifier.

export const INVALID = Symbol('ua.invalid');

export const UA_APPLICATION = 'ua';
export const UA_RESOURCE_TYPE = 'application';
export const UA_GRANTS_WRITE = 'ua.grants.write';
export const UA_GRANT_ADMIN_ROLE = 'grant-admin';

export const PRINCIPAL_STATUSES = Object.freeze(['active', 'disabled']);
export const SESSION_STATES = Object.freeze(['active', 'revoked', 'expired', 'none']);

const PRINCIPAL_KEYS = Object.freeze(['kind', 'id', 'status', 'session', 'permissionVersion']);

const PRINCIPAL_ID = /^[A-Za-z0-9_-]{22}$/;
const APPLICATION_ID = /^[a-z][a-z0-9-]{1,31}$/;
const SEGMENT = /^[a-z][a-z0-9-]{0,31}$/;
const GRANT_ID = /^[A-Za-z0-9_-]{1,64}$/;
const KIND = /^[a-z]{1,16}$/;
const RESOURCE_ID = /^([a-z][a-z0-9-]{1,31}):([a-z][a-z0-9-]{0,31})\/([A-Za-z0-9_-]{1,64})$/;
const ACTION_ID = /^([a-z][a-z0-9-]{1,31})\.([a-z][a-z0-9-]{0,31})\.([a-z][a-z0-9-]{0,31})$/;

const OBJECT_PROTO = Object.getPrototypeOf({});
const ARRAY_PROTO = Object.getPrototypeOf([]);

const matches = (re, value) => typeof value === 'string' && re.test(value);

export const isPrincipalId = (value) => matches(PRINCIPAL_ID, value);
export const isApplicationId = (value) => matches(APPLICATION_ID, value);
export const isResourceType = (value) => matches(SEGMENT, value);
export const isRoleId = (value) => matches(SEGMENT, value);
export const isGrantId = (value) => matches(GRANT_ID, value);
export const isVersion = (value) => Number.isSafeInteger(value) && value >= 0;

// `<app>:<type>/<localId>` → parts, or null.
export function parseResourceId(value) {
  if (typeof value !== 'string') return null;
  const m = RESOURCE_ID.exec(value);
  return m ? Object.freeze({ applicationId: m[1], type: m[2], localId: m[3] }) : null;
}

// `<app>.<area>.<verb>` → parts, or null.
export function parseActionId(value) {
  if (typeof value !== 'string') return null;
  const m = ACTION_ID.exec(value);
  return m ? Object.freeze({ applicationId: m[1], area: m[2], verb: m[3] }) : null;
}

// Own string-keyed enumerable data properties of a plain object, as a Map.
// Returns { entries } or { problem }. `max` bounds the key count before any
// property is read.
export function plainEntries(value, max) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return { problem: 'not_object' };
  const proto = Object.getPrototypeOf(value);
  if (proto !== OBJECT_PROTO && proto !== null) return { problem: 'not_plain_object' };
  const keys = Reflect.ownKeys(value);
  if (keys.length > max) return { problem: 'too_many' };
  const entries = new Map();
  for (const key of keys) {
    if (typeof key !== 'string') return { problem: 'symbol_key' };
    const desc = Reflect.getOwnPropertyDescriptor(value, key);
    if (!desc || !('value' in desc)) return { problem: 'accessor_property' };
    if (!desc.enumerable) return { problem: 'hidden_property' };
    entries.set(key, desc.value);
  }
  return { entries };
}

// Elements of a dense plain array with no extra properties.
// Returns { items } or { problem }.
export function plainArray(value, max) {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== ARRAY_PROTO) return { problem: 'not_array' };
  const length = Reflect.getOwnPropertyDescriptor(value, 'length').value;
  if (length > max) return { problem: 'too_many' };
  if (Reflect.ownKeys(value).length !== length + 1) return { problem: 'sparse_or_extra' };
  const items = [];
  for (let i = 0; i < length; i++) {
    const desc = Reflect.getOwnPropertyDescriptor(value, String(i));
    if (!desc || !('value' in desc)) return { problem: 'accessor_property' };
    items.push(desc.value);
  }
  return { items };
}

// Exactly `keys`, nothing more or less, as a null-prototype record.
export function readRecord(value, keys) {
  const { entries } = plainEntries(value, keys.length);
  if (!entries || entries.size !== keys.length) return INVALID;
  const out = Object.create(null);
  for (const key of keys) {
    if (!entries.has(key)) return INVALID;
    out[key] = entries.get(key);
  }
  return out;
}

// A Principal is input data, not proof of identity: the production caller
// must have authenticated it and checked that it is current (see README).
export function readPrincipal(value) {
  const r = readRecord(value, PRINCIPAL_KEYS);
  if (r === INVALID) return INVALID;
  if (!matches(KIND, r.kind)) return INVALID;
  if (!isPrincipalId(r.id)) return INVALID;
  if (!PRINCIPAL_STATUSES.includes(r.status)) return INVALID;
  if (!SESSION_STATES.includes(r.session)) return INVALID;
  if (!isVersion(r.permissionVersion)) return INVALID;
  return Object.freeze({
    kind: r.kind,
    id: r.id,
    status: r.status,
    session: r.session,
    permissionVersion: r.permissionVersion,
  });
}
