// Phase 8: deploy hardening. Client address trust modes (TRUSTED_PROXY), the operator token on
// GET /api/fraud/alerts, and the global cap on GET /api/reissue/challenge.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { NextRequest } from "next/server";
import { clientKey, SHARED_KEY, trustedProxy } from "@/lib/http/client-key";
import { checkOperatorAccess, MIN_OPERATOR_TOKEN_LENGTH } from "@/lib/fraud/handlers";
import { memoryFraudStore } from "@/lib/fraud/log";
import { configureFraudBackend } from "@/lib/fraud/server";
import { memoryNonceStore } from "@/lib/reissue/nonces";
import { CHALLENGE_GLOBAL_LIMIT, configureReissueBackend } from "@/lib/reissue/server";

const req = (headers: Record<string, string> = {}, url = "http://localhost/x") => new NextRequest(url, { headers });

let savedProxy: string | undefined;
beforeEach(() => {
  savedProxy = process.env.TRUSTED_PROXY;
});
afterEach(() => {
  if (savedProxy === undefined) delete process.env.TRUSTED_PROXY;
  else process.env.TRUSTED_PROXY = savedProxy;
});

describe("TRUSTED_PROXY parsing", () => {
  it("unset or empty = none; names are case-insensitive and trimmed", () => {
    expect(trustedProxy({})).toBe("none");
    expect(trustedProxy({ TRUSTED_PROXY: "" })).toBe("none");
    expect(trustedProxy({ TRUSTED_PROXY: " Caddy " })).toBe("caddy");
    expect(trustedProxy({ TRUSTED_PROXY: "CLOUDFLARE" })).toBe("cloudflare");
    expect(trustedProxy({ TRUSTED_PROXY: "none" })).toBe("none");
  });

  it("an unknown value fails safe to none, with a warning", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      for (const v of ["nginx", "true", "1", "caddy,cloudflare", "*"]) expect(trustedProxy({ TRUSTED_PROXY: v })).toBe("none");
      expect(warn).toHaveBeenCalled();
    } finally {
      warn.mockRestore();
    }
  });
});

describe("clientKey", () => {
  const spoof = { "x-forwarded-for": "203.0.113.7", "cf-connecting-ip": "198.51.100.9", "x-real-ip": "192.0.2.1" };

  it("none: every forwarded header is ignored, all clients share one key", () => {
    expect(clientKey(req(spoof), "none")).toBe(SHARED_KEY);
    expect(clientKey(req({ "x-forwarded-for": "10.0.0.1" }), "none")).toBe(clientKey(req({ "x-forwarded-for": "10.0.0.2" }), "none"));
    expect(clientKey(req(), "none")).toBe(SHARED_KEY);
  });

  it("caddy: the right-most X-Forwarded-For entry (the one Caddy appended), never CF-Connecting-IP", () => {
    expect(clientKey(req({ "x-forwarded-for": "203.0.113.7" }), "caddy")).toBe("203.0.113.7");
    // A client-forged left part cannot choose the bucket.
    expect(clientKey(req({ "x-forwarded-for": "1.2.3.4, 5.6.7.8, 203.0.113.7" }), "caddy")).toBe("203.0.113.7");
    expect(clientKey(req({ "x-forwarded-for": "1.2.3.4,203.0.113.7 " }), "caddy")).toBe("203.0.113.7");
    // CF-Connecting-IP is not looked at in caddy mode.
    expect(clientKey(req({ "cf-connecting-ip": "198.51.100.9" }), "caddy")).toBe(SHARED_KEY);
    expect(clientKey(req(spoof), "caddy")).toBe("203.0.113.7");
  });

  it("caddy: IPv6 keyed per /64; garbage, empty or over-long values fall back to the shared key", () => {
    expect(clientKey(req({ "x-forwarded-for": "2001:DB8::1" }), "caddy")).toBe("2001:db8:0:0::/64");
    for (const bad of ["not-an-ip", "", " , ", "203.0.113.7, evil", "203.0.113.7:443", "1".repeat(100), "unknown"]) {
      expect(clientKey(req({ "x-forwarded-for": bad }), "caddy")).toBe(SHARED_KEY);
    }
  });

  it("cloudflare: CF-Connecting-IP only; X-Forwarded-For is ignored", () => {
    expect(clientKey(req(spoof), "cloudflare")).toBe("198.51.100.9");
    expect(clientKey(req({ "x-forwarded-for": "203.0.113.7" }), "cloudflare")).toBe(SHARED_KEY);
    expect(clientKey(req({ "cf-connecting-ip": "nope" }), "cloudflare")).toBe(SHARED_KEY);
  });

  it("reads TRUSTED_PROXY from the environment on every call; an invalid value ignores the headers", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      process.env.TRUSTED_PROXY = "caddy";
      expect(clientKey(req(spoof))).toBe("203.0.113.7");
      process.env.TRUSTED_PROXY = "cloudflare";
      expect(clientKey(req(spoof))).toBe("198.51.100.9");
      delete process.env.TRUSTED_PROXY;
      expect(clientKey(req(spoof))).toBe(SHARED_KEY);
      process.env.TRUSTED_PROXY = "x-forwarded-for";
      expect(clientKey(req(spoof))).toBe(SHARED_KEY);
    } finally {
      warn.mockRestore();
    }
  });

  it("route level: with TRUSTED_PROXY unset, rotating a spoofed X-Forwarded-For does not escape the per-address limit", async () => {
    delete process.env.TRUSTED_PROXY;
    configureReissueBackend(memoryNonceStore());
    const ch = await import("@/app/api/reissue/challenge/route");
    const codes: number[] = [];
    for (let i = 0; i < 61; i++) {
      codes.push((await ch.GET(req({ "x-forwarded-for": `10.8.0.${i}` }, "http://localhost/api/reissue/challenge"))).status);
    }
    expect(codes.slice(0, 60).every((c) => c === 200)).toBe(true);
    expect(codes[60]).toBe(429);
  });
});

describe("operator token (GET /api/fraud/alerts)", () => {
  const TOKEN = "operator-token-for-phase8-tests-".padEnd(48, "z");
  const bearer = (t: string) => ({ authorization: `Bearer ${t}` });

  it("checkOperatorAccess: 503 unset/short, 429 before the token check, 401 missing/wrong, null when right", () => {
    expect(checkOperatorAccess(bearer(TOKEN).authorization, { operatorToken: undefined })?.status).toBe(503);
    const short = "s".repeat(MIN_OPERATOR_TOKEN_LENGTH - 1);
    expect(checkOperatorAccess(`Bearer ${short}`, { operatorToken: short })?.status).toBe(503);
    expect(checkOperatorAccess(null, { operatorToken: TOKEN, allow: () => false })?.status).toBe(429);
    expect(checkOperatorAccess(`Bearer ${TOKEN}`, { operatorToken: TOKEN, allow: () => false })?.status).toBe(429);
    expect(checkOperatorAccess(null, { operatorToken: TOKEN })?.status).toBe(401);
    expect(checkOperatorAccess(`Bearer ${TOKEN}x`, { operatorToken: TOKEN })?.status).toBe(401);
    expect(checkOperatorAccess(`Bearer ${TOKEN.slice(0, -1)}`, { operatorToken: TOKEN })?.status).toBe(401);
    expect(checkOperatorAccess(TOKEN, { operatorToken: TOKEN })?.status).toBe(401);
    expect(checkOperatorAccess(`Basic ${TOKEN}`, { operatorToken: TOKEN })?.status).toBe(401);
    expect(checkOperatorAccess(`Bearer ${TOKEN}`, { operatorToken: TOKEN })).toBeNull();
  });

  describe("route", () => {
    let saved: string | undefined;
    beforeEach(() => {
      saved = process.env.OPERATOR_TOKEN;
      process.env.TRUSTED_PROXY = "caddy";
      configureFraudBackend(memoryFraudStore());
    });
    afterEach(() => {
      if (saved === undefined) delete process.env.OPERATOR_TOKEN;
      else process.env.OPERATOR_TOKEN = saved;
    });
    const get = async (headers: Record<string, string>) => {
      const { GET } = await import("@/app/api/fraud/alerts/route");
      return GET(req(headers, "http://localhost/api/fraud/alerts"));
    };

    it("503 when OPERATOR_TOKEN is unset or short (fail closed), even with a header", async () => {
      delete process.env.OPERATOR_TOKEN;
      expect((await get({ ...bearer(TOKEN), "x-forwarded-for": "10.9.0.1" })).status).toBe(503);
      process.env.OPERATOR_TOKEN = "short";
      expect((await get({ ...bearer("short"), "x-forwarded-for": "10.9.0.1" })).status).toBe(503);
    });

    it("401 without or with a wrong token; 200 with the right one; never cached", async () => {
      process.env.OPERATOR_TOKEN = TOKEN;
      const none = await get({ "x-forwarded-for": "10.9.0.2" });
      expect(none.status).toBe(401);
      expect(none.headers.get("cache-control")).toBe("no-store");
      expect((await get({ ...bearer("wrong-token-wrong-token-wrong-token-x"), "x-forwarded-for": "10.9.0.2" })).status).toBe(401);
      const ok = await get({ ...bearer(TOKEN), "x-forwarded-for": "10.9.0.2" });
      expect(ok.status).toBe(200);
      expect(ok.headers.get("cache-control")).toBe("no-store");
      expect(await ok.json()).toMatchObject({ alerts: [], events: [] });
    });

    it("guesses count against the rate limit: after 600 wrong tokens even the right one gets 429; another address is fine", async () => {
      process.env.OPERATOR_TOKEN = TOKEN;
      const a = { "x-forwarded-for": "10.9.1.1" };
      for (let i = 0; i < 600; i++) expect((await get({ ...bearer(`guess-${i}`), ...a })).status).toBe(401);
      expect((await get({ ...bearer(TOKEN), ...a })).status).toBe(429);
      expect((await get({ ...bearer(TOKEN), "x-forwarded-for": "10.9.1.2" })).status).toBe(200);
    });
  });
});

describe("GET /api/reissue/challenge global cap", () => {
  beforeEach(() => {
    process.env.TRUSTED_PROXY = "caddy";
  });

  it(`at most ${CHALLENGE_GLOBAL_LIMIT} challenges per window from all addresses together; refused ones write no row`, async () => {
    const nonces = memoryNonceStore();
    configureReissueBackend(nonces);
    const ch = await import("@/app/api/reissue/challenge/route");
    const get = (addr: string) => ch.GET(req({ "x-forwarded-for": addr }, "http://localhost/api/reissue/challenge"));
    for (let i = 0; i < CHALLENGE_GLOBAL_LIMIT; i++) expect((await get(`10.10.${i >> 8}.${i & 255}`)).status).toBe(200);
    const over = await get("10.11.0.1");
    expect(over.status).toBe(429);
    // Seconds until the global window (opened by the first request, moments ago) ends.
    expect(Number(over.headers.get("retry-after"))).toBeGreaterThan(590);
    expect(Number(over.headers.get("retry-after"))).toBeLessThanOrEqual(600);
    expect(nonces.rows.size).toBe(CHALLENGE_GLOBAL_LIMIT);
  });

  it("an address over its own limit does not use up the global budget", async () => {
    const nonces = memoryNonceStore();
    configureReissueBackend(nonces);
    const ch = await import("@/app/api/reissue/challenge/route");
    const get = (addr: string) => ch.GET(req({ "x-forwarded-for": addr }, "http://localhost/api/reissue/challenge"));
    let ok = 0;
    for (let i = 0; i < 200; i++) if ((await get("10.12.0.1")).status === 200) ok++;
    expect(ok).toBe(60);
    for (let i = 0; i < CHALLENGE_GLOBAL_LIMIT - 60; i++) expect((await get(`10.13.${i >> 8}.${i & 255}`)).status).toBe(200);
    expect((await get("10.14.0.1")).status).toBe(429);
    expect(nonces.rows.size).toBe(CHALLENGE_GLOBAL_LIMIT);
  });
});
