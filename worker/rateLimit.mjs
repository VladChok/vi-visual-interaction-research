// Rate limiter abstraction for POST /auth/login.
//
// Production MUST use CloudflareRateLimiter, backed by the Workers Rate
// Limiting binding (edge-enforced, works across colos). MemoryRateLimiter is
// a LOCAL DEV / TEST FALLBACK ONLY: it is per-process, in-memory, and gives
// no guarantee across multiple Worker isolates or edge locations. It exists
// only because the real binding cannot be emulated outside a deployed
// Worker / real `wrangler dev` session, and must never be treated as a
// production guarantee.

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
