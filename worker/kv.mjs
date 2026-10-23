// KV abstraction: get/put/delete/list, matching the subset of the Cloudflare
// Workers KV API this project uses. Two implementations are provided here,
// both for LOCAL DEV / TEST only:
//
// - createMemoryKv(): in-memory Map, used by the unit test suite.
// - createFileKv(): JSON-file-backed, used by the local dev server and the
//   manage-keys CLI so they share state across separate process runs.
//
// Neither reproduces real Cloudflare KV's distributed, eventually-consistent
// behaviour. Production MUST bind a real KV namespace (env.ACCESS_KV) —
// these are stand-ins so the gate can be built and tested without one.

import fs from 'node:fs';
import path from 'node:path';

export function createMemoryKv() {
  const store = new Map();
  return {
    async get(key) {
      const entry = store.get(key);
      if (!entry) return null;
      if (entry.expiresAt && Date.now() > entry.expiresAt) { store.delete(key); return null; }
      return entry.value;
    },
    async put(key, value, opts = {}) {
      store.set(key, { value, expiresAt: opts.expirationTtl ? Date.now() + opts.expirationTtl * 1000 : undefined });
    },
    async delete(key) {
      store.delete(key);
    },
    async list({ prefix = '' } = {}) {
      return { keys: [...store.keys()].filter(k => k.startsWith(prefix)).map(name => ({ name })) };
    },
  };
}

export function createFileKv(filePath) {
  function load() {
    try { return JSON.parse(fs.readFileSync(filePath, 'utf8')); } catch { return {}; }
  }
  function save(data) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
  }
  return {
    async get(key) {
      const data = load();
      const entry = data[key];
      if (!entry) return null;
      if (entry.expiresAt && Date.now() > entry.expiresAt) { delete data[key]; save(data); return null; }
      return entry.value;
    },
    async put(key, value, opts = {}) {
      const data = load();
      data[key] = { value, expiresAt: opts.expirationTtl ? Date.now() + opts.expirationTtl * 1000 : undefined };
      save(data);
    },
    async delete(key) {
      const data = load();
      delete data[key];
      save(data);
    },
    async list({ prefix = '' } = {}) {
      const data = load();
      return { keys: Object.keys(data).filter(k => k.startsWith(prefix)).map(name => ({ name })) };
    },
  };
}
