// Rate limiter abstraction for POST /auth/login.
//
// Production MUST use CloudflareRateLimiter, backed by the Workers Rate
// Limiting binding (edge-enforced, works across colos). MemoryRateLimiter is
// a LOCAL DEV / TEST FALLBACK ONLY: it is per-process, in-memory, and gives
// no guarantee across multiple Worker isolates or edge locations. It exists
// only because the real binding cannot be emulated outside a deployed
// Worker / real `wrangler dev` session, and must never be treated as a
// production guarantee.
//
// Both classes below are v0.1's own (worker/handler.mjs, env.AUTH_LOGIN_LIMITER):
// untouched by P2.4-B3, which only adds the functions after them, for the
// current v2 gateway (worker/v2/gateway.mjs) and the Admin Worker
// (worker/admin/handler.mjs). v0.1's hookup is deliberately optional — no
// binding configured simply means no rate limiting, same as always; it is
// not part of this hardening pass (see docs/private-access-v2.md, "Why
// v0.1's files are untouched"). The two halves of this file share a module
// only because they both live in "the rate-limit adapter," not because they
// share behavior: v0.1's is opt-in and lenient, P2.4-B3's is fail-closed
// once explicitly enforced — see checkRateLimit() below for why that split
// exists.

export class MemoryRateLimiter {
  constructor({ limit = 5, windowMs = 60_000 } = {}) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.hits = new Map();
  }

  async check(key) {
    const now = Date.now();
    const recent = (this.hits.get(key) || []).filter(t => now - t < this.windowMs);
    recent.push(now);
    this.hits.set(key, recent);
    return recent.length <= this.limit;
  }
}

// Thin wrapper around the real Cloudflare Workers Rate Limiting binding.
// Not exercised in this pass (no binding exists without a real deploy) —
// included so worker/handler.mjs has a single `check(key)` interface
// regardless of which implementation `env.AUTH_LOGIN_LIMITER` is.
export class CloudflareRateLimiter {
  constructor(binding) {
    this.binding = binding;
  }

  async check(key) {
    const { success } = await this.binding.limit({ key });
    return success;
  }
}

// ---------------------------------------------------------------------------
// P2.4-B3 (M-03): the v2 gateway and Admin Worker adapter.
//
// Same underlying Cloudflare primitive as CloudflareRateLimiter above — a
// `ratelimits` binding, `env.<NAME>.limit({ key, limit, period }) =>
// Promise<{ success: boolean }>`, confirmed present in this repo's pinned
// Wrangler 4.152.0 / Miniflare (`validateRateLimitBinding`, the local
// `RateLimiterObject` Durable Object) — never a Workers KV counter and
// never a process-local counter: in production the binding is Cloudflare's
// own distributed rate limiter; locally it is backed by a real (ephemeral,
// wall-clock-windowed) Durable Object the test harness already runs, so
// this is exercised deterministically without any Cloudflare account or
// resource.
//
// Unlike CloudflareRateLimiter.check() above, checkRateLimit() is a no-op
// pass-through unless `mode === 'enforced'` (v0.1's gateway never sets this
// and keeps working exactly as before — see docs/private-access-v2.md,
// "P2.4-B3"), and once enforced, fails closed: a missing binding, a
// missing/invalid key, or the binding call itself throwing all deny the
// request the same way an exceeded limit would. Nothing here is ever
// allowed to silently let a request through because the limiter couldn't
// be reached — the distinction CloudflareRateLimiter.check() doesn't make.
import { sha256Hex } from './auth.mjs';

export const MIN_IP_SALT_LENGTH = 32;

// A rate-limit key derived from the caller's IP, salted and hashed so the
// raw address is never the key's content: an IPv4 address is brute-forceable
// from an unsalted hash in seconds, so the salt is required configuration,
// not an optional nicety, and is never logged. `scope` keeps unrelated
// limiters' keyspaces apart even if a key ever leaked into view.
export async function hashedIpKey(request, salt, scope) {
  const ip = request.headers.get('cf-connecting-ip');
  if (typeof ip !== 'string' || !ip) return null;
  if (typeof salt !== 'string' || salt.length < MIN_IP_SALT_LENGTH) return null;
  const digest = await sha256Hex(`${salt}:${scope}:${ip}`);
  return `${scope}:${digest.slice(0, 40)}`;
}

// reason is one of: 'unconfigured' (mode is enforced but the binding, key or
// salt is missing/invalid — a deployment/config problem, never the caller's
// fault), 'unavailable' (the binding call itself threw), 'limited' (a real,
// correctly-computed answer: too many requests). Callers map 'unconfigured'
// and 'unavailable' to the same generic fail-closed response (503) they
// already use for other infrastructure problems, and 'limited' to 429.
//
// `period` is accepted here only to compute Retry-After and to catch an
// out-of-band config value (must be 10 or 60, same constraint Wrangler
// enforces on the binding's own `simple.period`) — it is never sent to the
// binding. The documented call contract is `env.NAME.limit({ key })`:
// `limit`/`period` are fixed once, by the `simple: { limit, period }` block
// in wrangler config at binding-creation time, not a per-call override —
// confirmed against Wrangler's binding validator, not assumed from how the
// local Miniflare emulator happens to also accept (and default from) those
// same two properties when present. Passing them here anyway would be
// relying on mock-only leniency, not the real, documented API.
export async function checkRateLimit({ mode, binding, key, period = 60 }) {
  if (mode !== 'enforced') return { allowed: true };
  if (!binding || typeof binding.limit !== 'function') return { allowed: false, reason: 'unconfigured' };
  if (typeof key !== 'string' || !key) return { allowed: false, reason: 'unconfigured' };
  if (period !== 10 && period !== 60) return { allowed: false, reason: 'unconfigured' };
  let result;
  try {
    result = await binding.limit({ key });
  } catch {
    return { allowed: false, reason: 'unavailable' };
  }
  if (!result || result.success !== true) return { allowed: false, reason: 'limited', retryAfterSeconds: period };
  return { allowed: true };
}
