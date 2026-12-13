import { describe, it, expect, beforeAll } from "vitest";
import { NextRequest } from "next/server";
import { toB64u } from "@/lib/crypto/encoding";
import { createRateLimiter } from "@/lib/http/rate-limit";
import { DEMO_BANK_LOGIN } from "@/lib/bank/demo-login";

beforeAll(() => {
  process.env.SESSION_SECRET ??= toB64u(crypto.getRandomValues(new Uint8Array(32)));
});

let ipCounter = 0;
function login(body: unknown, ip = `10.0.0.${++ipCounter}`) {
  return new NextRequest("http://localhost/api/bank/login", {
    method: "POST",
    headers: { "content-type": "application/json", "x-forwarded-for": ip },
    body: JSON.stringify(body),
  });
}

describe("rate limiter blocked()", () => {
  it("reports over-limit without counting a hit", () => {
    let t = 0;
    const rl = createRateLimiter({ limit: 2, windowMs: 1000, now: () => t });
    expect(rl.blocked("a")).toBe(false);
    rl.hit("a");
    rl.hit("a");
    expect(rl.blocked("a")).toBe(true);
    expect(rl.blocked("a")).toBe(true);
    t = 1000;
    expect(rl.blocked("a")).toBe(false);
  });
});

describe("POST /api/bank/login rate limits", () => {
  it("successful logins never lock the demo worker out", async () => {
    const { POST } = await import("@/app/api/bank/login/route");
    for (let i = 0; i < 15; i++) {
      const res = await POST(login(DEMO_BANK_LOGIN));
      expect(res.status).toBe(200);
    }
  });

  it("10 failed logins for a username block it (even with the right password) from any address", async () => {
    const { POST } = await import("@/app/api/bank/login/route");
    const username = "lockme";
    for (let i = 0; i < 10; i++) expect((await POST(login({ username, password: "nope" }))).status).toBe(401);
    expect((await POST(login({ username, password: "nope" }))).status).toBe(429);
    // other usernames, including the demo worker, are unaffected
    expect((await POST(login(DEMO_BANK_LOGIN))).status).toBe(200);
  });

  it("per-address limit counts every attempt", async () => {
    const { POST } = await import("@/app/api/bank/login/route");
    const ip = "192.0.2.77";
    for (let i = 0; i < 30; i++) expect((await POST(login(DEMO_BANK_LOGIN, ip))).status).toBe(200);
    expect((await POST(login(DEMO_BANK_LOGIN, ip))).status).toBe(429);
  });
});
