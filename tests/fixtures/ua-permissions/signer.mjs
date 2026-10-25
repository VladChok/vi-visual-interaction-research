// TEST-ONLY envelope signer for the UA-2b-I1 tests (Node). Production
// signing does not exist yet (UA-2d, D13). Keys are random per test run and
// never written anywhere; nothing here is a real secret.
import { createHmac, randomBytes } from 'node:crypto';

import { ENVELOPE_FORMAT, OPERATION_REPLACE, canonicalJson, sha256Hex, signingInput } from '../../../ua/permissions/index.mjs';

export const TEST_STORE_ID = 'vi-ua-permissions/policy/test';
export const TEST_ACTOR = 'owner-manager';

export const newTestKey = () => randomBytes(32).toString('base64url');
export const newChangeId = () => `test-${randomBytes(12).toString('base64url')}`;
export const writeKeys = (entries) => JSON.stringify(Object.fromEntries(entries));

export async function digestOf(document) {
  return sha256Hex(canonicalJson(document));
}

// A complete, signed envelope. `override` changes any field AFTER the
// digest is computed but BEFORE signing (so the MAC still matches);
// `tamper` changes fields AFTER signing (so it does not).
export async function signEnvelope({ document, expected, key, keyVersion = 1, changeId = newChangeId(), actor = TEST_ACTOR,
  store = TEST_STORE_ID, issuedAt = Date.now(), lifetimeMs = 60_000, override = {}, tamper = {} }) {
  const fields = {
    format: ENVELOPE_FORMAT,
    operation: OPERATION_REPLACE,
    store,
    expectedPolicyVersion: expected,
    nextPolicyVersion: expected + 1,
    nextDigest: await digestOf(document),
    changeId,
    actor,
    issuedAt,
    expiresAt: issuedAt + lifetimeMs,
    keyVersion,
    ...override,
  };
  const mac = createHmac('sha256', Buffer.from(key, 'base64url')).update(signingInput(fields), 'utf8').digest('base64url');
  return { ...fields, mac, ...tamper };
}
