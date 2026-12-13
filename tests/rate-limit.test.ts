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

  it("does not grow without bound", () => {
    const t = 0;
    const rl = createRateLimiter({ limit: 1, windowMs: 1000, now: () => t, maxKeys: 2 });
    expect(rl.hit("a")).toBe(true);
    expect(rl.hit("b")).toBe(true);
    expect(rl.hit("c")).toBe(false); // full, nothing expired: refuse
  });
});
