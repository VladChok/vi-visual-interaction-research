// The UA-1 Principal, built only from a verified session projection.
//
// The projection is the non-null result of the session verification
// boundary — in production `createDurableObjectStore(env).validateSession()`
// (worker/v2/doStore.mjs → AccessUser DO). A non-null result already means:
// session active, user active, the user's current session, inside both
// TTLs. Nothing here re-checks those; it only refuses a projection that does
// not have the shape the boundary returns. Headers, bodies, query strings and
// caller arguments are never a source for any field.

const USER_ID = /^[A-Za-z0-9_-]{22}$/;
const OBJECT_PROTO = Object.getPrototypeOf({});

// Own enumerable data property of a plain object, or undefined. Accessors are
// not called.
function dataProperty(value, key) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  const proto = Object.getPrototypeOf(value);
  if (proto !== OBJECT_PROTO && proto !== null) return undefined;
  const desc = Reflect.getOwnPropertyDescriptor(value, key);
  if (!desc || !('value' in desc) || !desc.enumerable) return undefined;
  return desc.value;
}

// userId of a projection from the session boundary, or null.
export function userIdFromSession(projection) {
  const userId = dataProperty(projection, 'userId');
  const sessionId = dataProperty(projection, 'sessionId');
  const status = dataProperty(projection, 'status');
  if (typeof userId !== 'string' || !USER_ID.test(userId)) return null;
  if (typeof sessionId !== 'string' || sessionId.length === 0) return null;
  if (status !== 'active') return null;
  return userId;
}

// permissionVersion of `userId` in a ua.policy/1 document that compiled, or 0
// when the document does not list the user (UA-1 then answers
// unknown_principal before it ever compares versions).
export function permissionVersionIn(document, userId) {
  const entry = dataProperty(dataProperty(document, 'principals'), userId);
  const version = dataProperty(entry, 'permissionVersion');
  return Number.isSafeInteger(version) && version >= 0 ? version : 0;
}

export function buildPrincipal(userId, permissionVersion) {
  return Object.freeze({ kind: 'user', id: userId, status: 'active', session: 'active', permissionVersion });
}
