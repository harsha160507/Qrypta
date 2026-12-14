// Phase 8 adversarial tests: client address trust modes, operator token on GET /api/fraud/alerts,
// global cap on GET /api/reissue/challenge, and a source scan that every address-keyed limiter
// goes through clientKey. The "IPv6 per-address keys" and "full limiter table" tests are
// regression tests for defects found in review (per-/128 keys, a full table refusing new keys).
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { NextRequest } from "next/server";
import { clientKey, SHARED_KEY, trustedProxy } from "@/lib/http/client-key";
import { checkOperatorAccess, MIN_OPERATOR_TOKEN_LENGTH } from "@/lib/fraud/handlers";
import { memoryFraudStore } from "@/lib/fraud/log";
import { configureFraudBackend } from "@/lib/fraud/server";
import { memoryNonceStore } from "@/lib/reissue/nonces";
import { CHALLENGE_GLOBAL_LIMIT, configureReissueBackend } from "@/lib/reissue/server";

const req = (headers: Record<string, string> | Headers = {}, url = "http://localhost/x") => new NextRequest(url, { headers });
const xff = (v: string) => req({ "x-forwarded-for": v });

let savedProxy: string | undefined;
let savedToken: string | undefined;
beforeEach(() => {
  savedProxy = process.env.TRUSTED_PROXY;
  savedToken = process.env.OPERATOR_TOKEN;
});
afterEach(() => {
  if (savedProxy === undefined) delete process.env.TRUSTED_PROXY;
  else process.env.TRUSTED_PROXY = savedProxy;
  if (savedToken === undefined) delete process.env.OPERATOR_TOKEN;
  else process.env.OPERATOR_TOKEN = savedToken;
  vi.useRealTimers();
});

describe("TRUSTED_PROXY parsing (adversarial)", () => {
  it("odd casing and surrounding whitespace are accepted", () => {
    for (const v of ["CaDdY", "\tcaddy\n", "  CADDY", "caddy  "]) expect(trustedProxy({ TRUSTED_PROXY: v })).toBe("caddy");
    for (const v of ["ClOuDfLaRe", " cloudflare\r\n"]) expect(trustedProxy({ TRUSTED_PROXY: v })).toBe("cloudflare");
    expect(trustedProxy({ TRUSTED_PROXY: "NONE" })).toBe("none");
    expect(trustedProxy({ TRUSTED_PROXY: "   " })).toBe("none");
  });

  it("near-misses, lists, quotes and look-alike letters fail safe to none", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      for (const v of ['"caddy"', "'caddy'", "caddy;", "caddy cloudflare", "cloud flare", "cаddy" /* Cyrillic a */, "caddy\u0000", "cf", "x-forwarded-for", "TRUE", "yes", "caddy#comment"]) {
        expect(trustedProxy({ TRUSTED_PROXY: v })).toBe("none");
      }
    } finally {
      warn.mockRestore();
    }
  });

  it("warns once per distinct bad value, not on every request", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      for (let i = 0; i < 20; i++) trustedProxy({ TRUSTED_PROXY: "nginx-adv-1" });
      expect(warn).toHaveBeenCalledTimes(1);
      trustedProxy({ TRUSTED_PROXY: "nginx-adv-2" });
      expect(warn).toHaveBeenCalledTimes(2);
    } finally {
      warn.mockRestore();
    }
  });
});

describe("clientKey caddy mode (adversarial)", () => {
  it("several X-Forwarded-For headers: the right-most entry of the last header wins", () => {
    const h = new Headers();
    h.append("x-forwarded-for", "6.6.6.6");
    h.append("x-forwarded-for", "7.7.7.7, 203.0.113.9");
    expect(clientKey(req(h), "caddy")).toBe("203.0.113.9");
  });

  it("whitespace around entries is ignored", () => {
    expect(clientKey(xff("  1.1.1.1 ,\t 203.0.113.10  "), "caddy")).toBe("203.0.113.10");
  });

  it("empty right-most entry (trailing comma) does not fall back to a client-chosen left entry", () => {
    expect(clientKey(xff("203.0.113.11,"), "caddy")).toBe(SHARED_KEY);
    expect(clientKey(xff("203.0.113.11, ,"), "caddy")).toBe(SHARED_KEY);
    expect(clientKey(xff(",,,"), "caddy")).toBe(SHARED_KEY);
  });

  it("IPv6: bracketed or with a port is refused (shared); a bare one is keyed by its /64", () => {
    expect(clientKey(xff("[2001:db8::1]"), "caddy")).toBe(SHARED_KEY);
    expect(clientKey(xff("[2001:db8::1]:443"), "caddy")).toBe(SHARED_KEY);
    expect(clientKey(xff("2001:DB8::ABCD"), "caddy")).toBe("2001:db8:0:0::/64");
    expect(clientKey(xff("::1"), "caddy")).toBe("0:0:0:0::/64");
  });

  it("IPv4 with port, leading zeros, trailing dot, CIDR or hostnames is refused", () => {
    for (const bad of ["203.0.113.7:8080", "203.000.113.007", "203.0.113.7.", "203.0.113.0/24", "localhost", "example.com", "0x7f.1", "2130706433", "1.2.3", "256.1.1.1"]) {
      expect(clientKey(xff(bad), "caddy")).toBe(SHARED_KEY);
    }
  });

  it("over-long values: 45 chars (longest textual IPv6) accepted, 46+ refused, huge values do not throw", () => {
    const longest = "0000:0000:0000:0000:0000:ffff:255.255.255.255";
    expect(longest.length).toBe(45);
    expect(clientKey(xff(longest), "caddy")).toBe("255.255.255.255"); // IPv4-mapped
    expect(clientKey(xff("fe80::1%" + "a".repeat(60)), "caddy")).toBe(SHARED_KEY);
    expect(clientKey(xff("1.1.1.1, ".repeat(10_000) + "203.0.113.12"), "caddy")).toBe("203.0.113.12");
    expect(clientKey(xff("x".repeat(100_000)), "caddy")).toBe(SHARED_KEY);
  });

  it("header injection: CR/LF cannot be put into a forwarded header value", () => {
    expect(() => new Headers({ "x-forwarded-for": "1.2.3.4\r\nx-forwarded-for: 5.6.7.8" })).toThrow();
    expect(() => new Headers({ "x-forwarded-for": "1.2.3.4\n5.6.7.8" })).toThrow();
  });

  it("a spoofed CF-Connecting-IP, X-Real-IP or Forwarded header is ignored in caddy mode", () => {
    expect(clientKey(req({ "cf-connecting-ip": "198.51.100.1", "x-real-ip": "198.51.100.2", forwarded: "for=198.51.100.3" }), "caddy")).toBe(SHARED_KEY);
    expect(clientKey(req({ "cf-connecting-ip": "198.51.100.1", "x-forwarded-for": "203.0.113.13" }), "caddy")).toBe("203.0.113.13");
  });
});

describe("clientKey cloudflare and none modes (adversarial)", () => {
  it("cloudflare: a spoofed X-Forwarded-For never changes the key", () => {
    const a = clientKey(req({ "cf-connecting-ip": "198.51.100.20", "x-forwarded-for": "1.1.1.1" }), "cloudflare");
    const b = clientKey(req({ "cf-connecting-ip": "198.51.100.20", "x-forwarded-for": "2.2.2.2" }), "cloudflare");
    expect(a).toBe("198.51.100.20");
    expect(b).toBe(a);
  });

  it("cloudflare: a list, a port or brackets in CF-Connecting-IP is refused; IPv6 accepted", () => {
    for (const bad of ["1.1.1.1, 2.2.2.2", "1.1.1.1:80", "[2001:db8::2]", ""]) {
      expect(clientKey(req({ "cf-connecting-ip": bad }), "cloudflare")).toBe(SHARED_KEY);
    }
    expect(clientKey(req({ "cf-connecting-ip": "2001:DB8::2" }), "cloudflare")).toBe("2001:db8:0:0::/64");
  });

  it("none: nothing a client sends changes the key", () => {
    const variants: Record<string, string>[] = [{ "x-forwarded-for": "1.1.1.1" }, { "cf-connecting-ip": "1.1.1.1" }, { "x-real-ip": "1.1.1.1" }, {}];
    for (const h of variants) {
      expect(clientKey(req(h), "none")).toBe(SHARED_KEY);
    }
  });

  it("the shared key cannot be confused with a real address key", () => {
    expect(clientKey(xff("shared"), "caddy")).toBe(SHARED_KEY);
    expect(clientKey(xff("203.0.113.14"), "caddy")).not.toBe(SHARED_KEY);
  });

  it("non-canonical IPv6 spellings of one address get the same key; IPv4-mapped = the IPv4 address", () => {
    expect(clientKey(xff("2001:db8::1"), "caddy")).toBe(clientKey(xff("2001:db8:0:0:0:0:0:1"), "caddy"));
    expect(clientKey(xff("2001:0DB8:0000:0001::1"), "caddy")).toBe("2001:db8:0:1::/64");
    expect(clientKey(xff("::ffff:203.0.113.15"), "caddy")).toBe("203.0.113.15");
    expect(clientKey(xff("::FFFF:cb00:710f"), "caddy")).toBe("203.0.113.15");
    // Not mapped: IPv4-compatible (deprecated) and NAT64 prefixes stay IPv6 /64 keys.
    expect(clientKey(xff("::203.0.113.15"), "caddy")).toBe("0:0:0:0::/64");
    expect(clientKey(xff("64:ff9b::203.0.113.15"), "caddy")).toBe("64:ff9b:0:0::/64");
  });

  it("IPv6 zone ids are refused (shared key)", () => {
    for (const v of ["fe80::1%eth0", "fe80::1%1", "2001:db8::1%25eth0"]) expect(clientKey(xff(v), "caddy")).toBe(SHARED_KEY);
  });
});

describe("IPv6 per-address keys and a full limiter table (regressions)", () => {
  it("addresses in one IPv6 /64 (one customer's allocation) share one rate-limit key; other /64s do not", () => {
    // A single host on a /64 can pick 2^64 source addresses; per-/128 keys would make every
    // per-address limit unlimited for it.
    expect(clientKey(xff("2001:db8:1:2::1"), "caddy")).toBe(clientKey(xff("2001:db8:1:2::ffff"), "caddy"));
    expect(clientKey(xff("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "caddy")).toBe("2001:db8:1:2::/64");
    expect(clientKey(xff("2001:db8:1:3::1"), "caddy")).not.toBe(clientKey(xff("2001:db8:1:2::1"), "caddy"));
  });

  it("filling the limiter's key table (10,000) with rotated addresses does not lock out a new client", async () => {
    process.env.TRUSTED_PROXY = "caddy";
    const route = await import("@/app/api/sessions/[sessionId]/route");
    const { presentationGlobals } = await import("@/lib/presentation/session-server");
    presentationGlobals();
    const poll = (addr: string) =>
      route.GET(req({ "x-forwarded-for": addr }, "http://localhost/api/sessions/AAAAAAAAAAAAAAAAAAAAAA"), { params: Promise.resolve({ sessionId: "AAAAAAAAAAAAAAAAAAAAAA" }) });
    // 10,000 distinct /64s (one /64 would be one key now), then a newcomer goes to the
    // shared overflow bucket instead of being refused.
    for (let i = 0; i < 10_000; i++) await poll(`2001:db8:${(i >> 8).toString(16)}:${(i & 255).toString(16)}::1`);
    // An honest visitor who never sent a request before:
    expect((await poll("198.51.100.77")).status).not.toBe(429);
  }, 60_000);
});

describe("operator token (adversarial)", () => {
  const TOKEN = "adv-operator-token-0123456789abcdefghijkl";
  it("token handling at the access check", () => {
    expect(TOKEN.length).toBeGreaterThanOrEqual(MIN_OPERATOR_TOKEN_LENGTH);
    const chk = (h: string | null, token: string | undefined = TOKEN) => checkOperatorAccess(h, { operatorToken: token })?.status ?? 200;
    expect(chk(`Bearer ${TOKEN}`)).toBe(200);
    // exactly the minimum length is enabled, one less is closed
    const min = "m".repeat(MIN_OPERATOR_TOKEN_LENGTH);
    expect(chk(`Bearer ${min}`, min)).toBe(200);
    expect(chk(`Bearer ${min.slice(1)}`, min.slice(1))).toBe(503);
    expect(chk(null, "")).toBe(503);
    // the scheme is case-insensitive and any run of whitespace separates it (RFC 9110)
    for (const h of [`bearer ${TOKEN}`, `BEARER ${TOKEN}`, `Bearer  ${TOKEN}`, `Bearer\t${TOKEN}`]) expect(chk(h)).toBe(200);
    // anything else around the token is refused (fetch Headers trims the outer spaces itself)
    for (const h of [` Bearer ${TOKEN}`, `Bearer ${TOKEN} `, `Bearer ${TOKEN} extra`, `Bearer`, `Bearer `, TOKEN, `Token ${TOKEN}`, `Bearer ${TOKEN}\n`, `Bearer${TOKEN}`, `Bearer: ${TOKEN}`]) {
      expect(chk(h)).toBe(401);
    }
    // different length, prefix, suffix, case
    for (const t of [TOKEN.slice(0, 32), TOKEN + "a", TOKEN.toUpperCase(), TOKEN.slice(1) + "x", "a".repeat(10_000)]) expect(chk(`Bearer ${t}`)).toBe(401);
    // a configured token must be 32+ non-space characters, else the route is closed (503)
    expect(chk(`Bearer ${" ".repeat(40)}`, " ".repeat(40))).toBe(503);
    expect(chk(`Bearer x`, `${"a".repeat(20)} ${"b".repeat(20)}`)).toBe(503);
    expect(chk(`Bearer ${TOKEN}`, `${TOKEN}\n`)).toBe(503);
  });

  describe("route", () => {
    beforeEach(() => {
      process.env.TRUSTED_PROXY = "caddy";
      configureFraudBackend(memoryFraudStore());
    });
    const get = async (headers: Record<string, string>) => {
      const { GET } = await import("@/app/api/fraud/alerts/route");
      return GET(req(headers, "http://localhost/api/fraud/alerts"));
    };

    it("503 when unset, empty or short, whatever the header; never cached", async () => {
      for (const t of [undefined, "", "x".repeat(MIN_OPERATOR_TOKEN_LENGTH - 1)]) {
        if (t === undefined) delete process.env.OPERATOR_TOKEN;
        else process.env.OPERATOR_TOKEN = t;
        const r = await get({ authorization: `Bearer ${t ?? ""}`, "x-forwarded-for": "10.20.0.1" });
        expect(r.status).toBe(503);
        expect(r.headers.get("cache-control")).toBe("no-store");
      }
    });

    it("503 requests do not use up the limiter: once the token is set, the same address gets 200", async () => {
      delete process.env.OPERATOR_TOKEN;
      for (let i = 0; i < 650; i++) await get({ "x-forwarded-for": "10.20.0.2" });
      process.env.OPERATOR_TOKEN = TOKEN;
      expect((await get({ authorization: `Bearer ${TOKEN}`, "x-forwarded-for": "10.20.0.2" })).status).toBe(200);
    });

    it("trailing spaces in the header value are trimmed by fetch Headers: still 200", async () => {
      process.env.OPERATOR_TOKEN = TOKEN;
      expect((await get({ authorization: `Bearer ${TOKEN}   `, "x-forwarded-for": "10.20.0.3" })).status).toBe(200);
    });

    it("lowercase scheme is fine; missing scheme, wrong-length token: 401; 401 bodies hold no data", async () => {
      process.env.OPERATOR_TOKEN = TOKEN;
      expect((await get({ authorization: `bearer ${TOKEN}`, "x-forwarded-for": "10.20.0.4" })).status).toBe(200);
      for (const a of [TOKEN, `Bearer ${TOKEN}0`, `Bearer ${TOKEN.slice(0, -1)}`, `Basic ${Buffer.from("op:" + TOKEN).toString("base64")}`]) {
        const r = await get({ authorization: a, "x-forwarded-for": "10.20.0.4" });
        expect(r.status).toBe(401);
        const body = await r.json();
        expect(body).not.toHaveProperty("alerts");
        expect(body).not.toHaveProperty("events");
      }
    });

    it("wrong tokens count before the check; rotating a client-sent X-Forwarded-For left part does not escape", async () => {
      process.env.OPERATOR_TOKEN = TOKEN;
      for (let i = 0; i < 600; i++) {
        const r = await get({ authorization: `Bearer guess-${i}`, "x-forwarded-for": `9.9.${i >> 8}.${i & 255}, 10.20.0.5` });
        expect(r.status).toBe(401);
      }
      expect((await get({ authorization: `Bearer guess-x`, "x-forwarded-for": "10.20.0.5" })).status).toBe(429);
      expect((await get({ authorization: `Bearer ${TOKEN}`, "x-forwarded-for": "1.1.1.1, 10.20.0.5" })).status).toBe(429);
    });

    it("with TRUSTED_PROXY unset all callers share one bucket: 600 guesses lock the operator out too", async () => {
      delete process.env.TRUSTED_PROXY;
      process.env.OPERATOR_TOKEN = TOKEN;
      for (let i = 0; i < 600; i++) await get({ authorization: "Bearer nope", "x-forwarded-for": `10.21.${i >> 8}.${i & 255}` });
      expect((await get({ authorization: `Bearer ${TOKEN}`, "x-forwarded-for": "10.21.9.9" })).status).toBe(429);
    });
  });
});

describe("GET /api/reissue/challenge global cap (adversarial)", () => {
  const load = async () => {
    const nonces = memoryNonceStore();
    configureReissueBackend(nonces);
    const ch = await import("@/app/api/reissue/challenge/route");
    return { nonces, get: (addr: string) => ch.GET(req({ "x-forwarded-for": addr }, "http://localhost/api/reissue/challenge")) };
  };
  const addr = (prefix: number, i: number) => `10.${prefix}.${i >> 8}.${i & 255}`;

  beforeEach(() => {
    process.env.TRUSTED_PROXY = "caddy";
  });

  it("cap reached by busy addresses (60 each): everyone else is refused with Retry-After", async () => {
    const { nonces, get } = await load();
    for (let a = 0; a < CHALLENGE_GLOBAL_LIMIT / 60; a++) for (let i = 0; i < 60; i++) expect((await get(`10.30.0.${a}`)).status).toBe(200);
    const r = await get("10.31.0.1");
    expect(r.status).toBe(429);
    const ra = Number(r.headers.get("retry-after"));
    expect(ra).toBeGreaterThan(590);
    expect(ra).toBeLessThanOrEqual(600);
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(nonces.rows.size).toBe(CHALLENGE_GLOBAL_LIMIT);
  });

  it("per-address limit is checked first: its 429 writes no row and Retry-After counts down to that address's window end", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-14T11:00:00Z"));
    const { nonces, get } = await load();
    for (let i = 0; i < 60; i++) await get("10.32.0.1");
    vi.setSystemTime(new Date("2026-12-14T11:03:20.500Z"));
    const r = await get("10.32.0.1");
    expect(r.status).toBe(429);
    expect(r.headers.get("retry-after")).toBe("400"); // 399.5 s left, rounded up
    expect(nonces.rows.size).toBe(60);
  });

  it("global 429 Retry-After counts down to the global window end, not a fixed minute", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-14T12:00:00Z"));
    const { get } = await load();
    for (let i = 0; i < CHALLENGE_GLOBAL_LIMIT; i++) await get(addr(37, i));
    vi.setSystemTime(new Date("2026-12-14T12:09:59.200Z"));
    const r = await get("10.38.0.1");
    expect(r.status).toBe(429);
    expect(r.headers.get("retry-after")).toBe("1");
  });

  it("refusals after the cap do not write rows, however many addresses try", async () => {
    const { nonces, get } = await load();
    for (let i = 0; i < CHALLENGE_GLOBAL_LIMIT + 300; i++) await get(addr(33, i));
    expect(nonces.rows.size).toBe(CHALLENGE_GLOBAL_LIMIT);
  });

  it("the global window reopens after 10 minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-14T10:00:00Z"));
    const { get } = await load();
    for (let i = 0; i < CHALLENGE_GLOBAL_LIMIT; i++) await get(addr(34, i));
    expect((await get("10.35.0.1")).status).toBe(429);
    vi.setSystemTime(new Date("2026-12-14T10:05:00Z"));
    expect((await get("10.35.0.2")).status).toBe(429);
    vi.setSystemTime(new Date("2026-12-14T10:10:00.001Z"));
    expect((await get("10.35.0.3")).status).toBe(200);
  });

  it("TRUSTED_PROXY unset: everyone is one address, so 60 challenges in total", async () => {
    delete process.env.TRUSTED_PROXY;
    const { nonces, get } = await load();
    for (let i = 0; i < 100; i++) await get(addr(36, i));
    expect(nonces.rows.size).toBe(60);
  });
});

describe("source scan: address-keyed limiters go through clientKey", () => {
  const root = join(__dirname, "..", "src");
  const files: string[] = [];
  const walk = (d: string) => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|tsx)$/.test(n)) files.push(p);
    }
  };
  walk(root);
  const rel = (p: string) => relative(root, p).replace(/\\/g, "/");

  it("only http/client-key.ts reads client-address headers", () => {
    const offenders = files.filter((f) => rel(f) !== "lib/http/client-key.ts" && /x-forwarded-for|cf-connecting-ip|x-real-ip|true-client-ip|\bforwarded\b["']|req\.ip\b|socket\.remoteAddress/i.test(readFileSync(f, "utf8")));
    expect(offenders.map(rel)).toEqual([]);
  });

  it("every route limiter .hit() is keyed by clientKey or by the bank-session worker id", () => {
    const routes = files.filter((f) => /\/(route)\.ts$/.test(f.replace(/\\/g, "/")));
    const bad: string[] = [];
    for (const f of routes) {
      const src = readFileSync(f, "utf8");
      for (const m of src.matchAll(/Limiter\.hit\(((?:[^()]|\([^()]*\))*)\)/g)) {
        const arg = m[1].trim();
        const ok = /clientKey\(req\)/.test(arg) || arg === "workerId" || arg === "key" || arg === '"all"' || arg === "userKey";
        if (!ok) bad.push(`${rel(f)}: ${m[0]}`);
        if (arg === "key") expect(src).toMatch(/const key = clientKey\(req\)/);
      }
    }
    expect(bad).toEqual([]);
  });

  it("each route that is rate limited per address imports clientKey", () => {
    const need = ["app/api/bank/login/route.ts", "app/api/fraud/alerts/route.ts", "app/api/fraud/events/route.ts", "app/api/reissue/route.ts", "app/api/reissue/challenge/route.ts", "app/api/sessions/route.ts", "app/api/sessions/[sessionId]/route.ts", "app/api/status-list/[listId]/route.ts", "app/v/[sessionId]/route.ts"];
    for (const r of need) expect(readFileSync(join(root, r), "utf8")).toMatch(/import \{[^}]*\bclientKey\b[^}]*\} from "@\/lib\/(http\/client-key|bank\/session-server)"/);
    // the bank re-export is the same function
    expect(readFileSync(join(root, "lib/bank/session-server.ts"), "utf8")).toMatch(/export \{ clientKey \} from "@\/lib\/http\/client-key"/);
  });
});
