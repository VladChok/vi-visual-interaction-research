// TEST-ONLY Permission Worker for tests/ua-g0-rpc-isolation.test.mjs (UA-2b-G0),
// run in the local Wrangler runtime (Miniflare / workerd) — never deployed.
// It is NOT the UA-2b PermissionStore: the policy is a fake in-memory object,
// nothing is persisted, and no real policy document, key or secret is used.
//
// Exports, mirroring the UA-2b DESIGN R1 placement:
// - FakePolicyState: a Durable Object holding fake state in memory. Only this
//   Worker binds it (STATE).
// - PermissionReader: named entrypoint, snapshot() only.
// - PermissionWriter: named entrypoint, a test-only mutation plus history.
// - LeakyReader: a DELIBERATELY WRONG reader that inherits from the writer.
//   It exists only so the test can show an inherited write method is caught.
// - default: fetch answers 404 for every request; no HTTP mutation endpoint.
import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

const OBJECT_NAME = 'policy';
const FAKE_KEYS = ['fake', 'label', 'policyVersion'];

const plain = (doc) => JSON.parse(JSON.stringify(doc));

function isFakeDocument(doc) {
  return typeof doc === 'object' && doc !== null && !Array.isArray(doc)
    && Object.keys(doc).sort().join() === FAKE_KEYS.join()
    && doc.fake === true && typeof doc.label === 'string' && Number.isSafeInteger(doc.policyVersion);
}

export class FakePolicyState extends DurableObject {
  #versions = [{ fake: true, label: 'fake-policy-v1', policyVersion: 1 }];

  #head() {
    return this.#versions.at(-1);
  }

  snapshot() {
    const head = this.#head();
    return { policyVersion: head.policyVersion, document: plain(head) };
  }

  currentVersion() {
    return this.#head().policyVersion;
  }

  getVersion(version) {
    const found = this.#versions.find((d) => d.policyVersion === version);
    return found === undefined ? null : plain(found);
  }

  // Compare-and-swap on the fake document, the same rule as UA-2a's reference store.
  replace(document, expectedPolicyVersion) {
    if (!isFakeDocument(document)) return { ok: false, reason: 'invalid_policy' };
    const current = this.#head().policyVersion;
    if (expectedPolicyVersion !== current) return { ok: false, reason: 'version_conflict', currentVersion: current };
    if (document.policyVersion !== current + 1) return { ok: false, reason: 'version_not_next', currentVersion: current };
    this.#versions.push(plain(document));
    return { ok: true, policyVersion: document.policyVersion };
  }
}

const state = (env) => env.STATE.get(env.STATE.idFromName(OBJECT_NAME));

export class PermissionReader extends WorkerEntrypoint {
  async snapshot() {
    const { policyVersion, document } = await state(this.env).snapshot();
    return { policyVersion, document };
  }
}

export class PermissionWriter extends WorkerEntrypoint {
  async replace(document, expectedPolicyVersion) {
    return state(this.env).replace(document, expectedPolicyVersion);
  }

  async currentVersion() {
    return state(this.env).currentVersion();
  }

  async getVersion(version) {
    return state(this.env).getVersion(version);
  }
}

// DELIBERATELY WRONG (negative fixture): a reader built by extending the
// writer. RPC exposes inherited prototype methods, so replace() leaks.
export class LeakyReader extends PermissionWriter {
  async snapshot() {
    const { policyVersion, document } = await state(this.env).snapshot();
    return { policyVersion, document };
  }
}

export default {
  async fetch() {
    return new Response('not found', { status: 404 });
  },
};
