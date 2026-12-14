// Fixed-window rate limiter, in memory, per server process. Good enough for the demo
// (one Node process); it resets on restart and is not shared between instances.
//
// Memory is bounded: at most `maxKeys` keys (default 10,000) get their own window. When the
// table is full and sweeping expired windows frees nothing, a new key is not refused: its
// hit counts against one shared overflow bucket (OVERFLOW_KEY) with the same limit. So
// someone who rotates through many addresses can, at worst, use up the overflow bucket; keys
// already in the table (earlier visitors) keep their own windows, and new visitors share
// the overflow budget until old windows expire.

export interface RateLimiter {
  /** Count one hit for `key`; false if the key is over its limit in the current window. */
  hit(key: string): boolean;
  /** True if `key` is already over its limit in the current window (does not count a hit). */
  blocked(key: string): boolean;
  /**
   * Milliseconds until `key`'s current window ends (0 if it has none or it already ended).
   * A key that is not in the table answers for the overflow bucket if that is in use.
   */
  retryAfterMs(key: string): number;
}

/** The shared bucket new keys count against while the key table is full. Not a valid address. */
export const OVERFLOW_KEY = "\0overflow";

type Window = { start: number; count: number };

export function createRateLimiter(opts: { limit: number; windowMs: number; now?: () => number; maxKeys?: number }): RateLimiter {
  const now = opts.now ?? Date.now;
  const maxKeys = opts.maxKeys ?? 10_000;
  const windows = new Map<string, Window>();
  // Kept outside the map, so the overflow bucket always exists even when the map is full.
  let overflow: Window | undefined;

  const live = (w: Window | undefined, t: number) => !!w && t - w.start < opts.windowMs;
  /** The window a key is counted in right now (its own, else the overflow one if in use). */
  const windowOf = (key: string, t: number) => {
    const w = windows.get(key);
    if (w) return w;
    return windows.size >= maxKeys && live(overflow, t) ? overflow : undefined;
  };

  return {
    hit(key) {
      const t = now();
      let w = windows.get(key);
      if (!w || t - w.start >= opts.windowMs) {
        if (!w && windows.size >= maxKeys) {
          // Drop expired windows; if still full, count against the shared overflow bucket.
          for (const [k, v] of windows) if (t - v.start >= opts.windowMs) windows.delete(k);
          if (windows.size >= maxKeys) {
            if (!live(overflow, t)) overflow = { start: t, count: 0 };
            overflow!.count++;
            return overflow!.count <= opts.limit;
          }
        }
        w = { start: t, count: 0 };
        windows.set(key, w);
      }
      w.count++;
      return w.count <= opts.limit;
    },
    blocked(key) {
      const t = now();
      const w = windowOf(key, t);
      return live(w, t) && w!.count >= opts.limit;
    },
    retryAfterMs(key) {
      const t = now();
      const w = windowOf(key, t);
      return live(w, t) ? w!.start + opts.windowMs - t : 0;
    },
  };
}
