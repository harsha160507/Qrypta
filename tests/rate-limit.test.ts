import { describe, it, expect } from "vitest";
import { createRateLimiter } from "@/lib/http/rate-limit";

describe("createRateLimiter", () => {
  it("allows `limit` hits per window per key, then refuses until the window ends", () => {
    let t = 0;
    const rl = createRateLimiter({ limit: 3, windowMs: 1000, now: () => t });
    expect([rl.hit("a"), rl.hit("a"), rl.hit("a"), rl.hit("a")]).toEqual([true, true, true, false]);
    expect(rl.hit("b")).toBe(true); // keys are independent
    t = 999;
    expect(rl.hit("a")).toBe(false);
    t = 1000;
    expect(rl.hit("a")).toBe(true);
  });

  it("does not grow without bound: a full table sends new keys to one shared overflow bucket", () => {
    const t = 0;
    const rl = createRateLimiter({ limit: 1, windowMs: 1000, now: () => t, maxKeys: 2 });
    expect(rl.hit("a")).toBe(true);
    expect(rl.hit("b")).toBe(true);
    expect(rl.hit("c")).toBe(true); // full, nothing expired: counted in the overflow bucket
    expect(rl.hit("d")).toBe(false); // the overflow bucket (limit 1) is used up
    expect(rl.blocked("e")).toBe(true);
    expect(rl.hit("a")).toBe(false); // keys in the table keep their own windows
  });

  it("retryAfterMs: time left in the key's window, 0 when it has none", () => {
    let t = 0;
    const rl = createRateLimiter({ limit: 1, windowMs: 1000, now: () => t, maxKeys: 1 });
    expect(rl.retryAfterMs("a")).toBe(0);
    rl.hit("a");
    t = 250;
    expect(rl.retryAfterMs("a")).toBe(750);
    rl.hit("b"); // overflow bucket opens at 250
    t = 400;
    expect(rl.retryAfterMs("z")).toBe(850);
    t = 1000;
    expect(rl.retryAfterMs("a")).toBe(0);
  });
});
