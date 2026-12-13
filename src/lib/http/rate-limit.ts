// Fixed-window rate limiter, in memory, per server process. Good enough for the demo
// (one Node process); it resets on restart and is not shared between instances.

export interface RateLimiter {
  /** Count one hit for `key`; false if the key is over its limit in the current window. */
  hit(key: string): boolean;
  /** True if `key` is already over its limit in the current window (does not count a hit). */
  blocked(key: string): boolean;
}

export function createRateLimiter(opts: { limit: number; windowMs: number; now?: () => number; maxKeys?: number }): RateLimiter {
  const now = opts.now ?? Date.now;
  const maxKeys = opts.maxKeys ?? 10_000;
  const windows = new Map<string, { start: number; count: number }>();

  return {
    hit(key) {
      const t = now();
      let w = windows.get(key);
      if (!w || t - w.start >= opts.windowMs) {
        if (!w && windows.size >= maxKeys) {
          // Drop expired windows; if still full, refuse rather than grow without bound.
          for (const [k, v] of windows) if (t - v.start >= opts.windowMs) windows.delete(k);
          if (windows.size >= maxKeys) return false;
        }
        w = { start: t, count: 0 };
        windows.set(key, w);
      }
      w.count++;
      return w.count <= opts.limit;
    },
    blocked(key) {
      const w = windows.get(key);
      return !!w && now() - w.start < opts.windowMs && w.count >= opts.limit;
    },
  };
}
