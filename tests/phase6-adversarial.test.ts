// Phase 6 adversarial tests (independent tester pass): rule boundaries, weak-source pairing,
// privacy of stored rows, fraud-log failure/timeout vs verdict, external intake auth/caps/
// strict parsing, and 30-day retention edges.
import { describe, it, expect, beforeAll, beforeEach, vi } from "vitest";
import { NextRequest } from "next/server";
import { toB64u } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridSign, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { distanceKm } from "@/lib/fraud/geo";
import { checkEventAccess, handlePostEvent, MAX_EVENT_BYTES, parseEvent } from "@/lib/fraud/handlers";
import { memoryFraudStore, recordEvent, RETENTION_MS, SWEEP_EVERY_MS, type FraudStore } from "@/lib/fraud/log";
import { createFraudRecorder } from "@/lib/fraud/recorder";
import { deleteFraudRowsOlderThan } from "@/lib/fraud/retention";
import { scoreEvent, severityOf, type VerificationEvent } from "@/lib/fraud/rules";
import { configureFraudBackend } from "@/lib/fraud/server";
import { getWorker } from "@/lib/issuer/mock-workers";
import { loadIssuerKeys } from "@/lib/issuer/keys";
import { buildPresentation, matchRequest, pickDisclosures } from "@/lib/presentation/build";
import type { CreatedSession } from "@/lib/presentation/session-handler";
import { getVerifier } from "@/lib/presentation/verifiers";
import { issueSlips } from "@/lib/slips/issue";
import { memoryIssuerStore, type MemoryIssuerStore } from "@/lib/slips/registry";
import { configureIssuerBackend, issuerGlobals } from "@/lib/slips/server";
import type { Presentation, PresentationRequest, Slip } from "@/lib/types/slip";

const MIN = 60_000;
const T0 = Date.UTC(2026, 11, 14, 10, 0, 0);
const FP = "A".repeat(43);
const ev = (over: Partial<VerificationEvent> = {}): VerificationEvent => ({ slipFingerprint: FP, verifierId: "v1", verifierCategory: "delivery", result: "valid", timestamp: T0, ...over });
const lend = (id: string, t = T0, over: Partial<VerificationEvent> = {}) => ev({ verifierId: id, verifierCategory: "lending", timestamp: t, ...over });
/** n distinct lenders: n-1 in history spread inside the window, current at T0. */
const nLenders = (n: number) => {
  const past = Array.from({ length: n - 1 }, (_, i) => lend(`l-${i}`, T0 - (i + 1) * MIN));
  const cur = lend(`l-${n - 1}`);
  return { cur, history: [...past, cur] };
};
const ruleScore = (r: ReturnType<typeof scoreEvent>, rule: string) => r.hits.find((h) => h.rule === rule)?.score;

describe("loan stacking boundaries", () => {
  it("4 → none, 5 → 40, 14 → 40, 15 → 80, 16+ stays 80 (not added)", () => {
    const want: Record<number, number | undefined> = { 4: undefined, 5: 40, 14: 40, 15: 80, 30: 80 };
    for (const [n, score] of Object.entries(want)) {
      const { cur, history } = nLenders(Number(n));
      const r = scoreEvent(cur, history);
      expect(ruleScore(r, "loanStacking"), `n=${n}`).toBe(score);
      expect(r.hits.filter((h) => h.rule === "loanStacking").length).toBeLessThanOrEqual(1);
    }
  });
  it("60-min window: exactly 60 min ago counts, 60 min + 1 ms does not", () => {
    const base = [lend("a", T0 - 5 * MIN), lend("b", T0 - 4 * MIN), lend("c", T0 - 3 * MIN)];
    const cur = lend("e");
    expect(ruleScore(scoreEvent(cur, [...base, lend("d", T0 - 60 * MIN), cur]), "loanStacking")).toBe(40);
    expect(ruleScore(scoreEvent(cur, [...base, lend("d", T0 - 60 * MIN - 1), cur]), "loanStacking")).toBeUndefined();
  });
  it("the same lender repeated is one lender; the current lender repeated in history is not double counted", () => {
    const h = [lend("a", T0 - 1 * MIN), lend("a", T0 - 2 * MIN), lend("b", T0 - 3 * MIN), lend("b", T0 - 4 * MIN), lend("c", T0 - 5 * MIN), lend("d", T0 - 6 * MIN), lend("d", T0 - 7 * MIN)];
    const cur = lend("d");
    expect(ruleScore(scoreEvent(cur, [...h, cur]), "loanStacking")).toBeUndefined(); // a,b,c,d = 4
  });
  it("non-lending verifiers never count, even with many; a non-lending current event never fires", () => {
    const others = Array.from({ length: 20 }, (_, i) => ev({ verifierId: `d-${i}`, verifierCategory: (["delivery", "ride_hailing", "insurance", "other", "home_services"] as const)[i % 5], timestamp: T0 - (i + 1) * 1000 }));
    const cur = lend("x");
    expect(ruleScore(scoreEvent(cur, [...others, lend("y", T0 - MIN), lend("z", T0 - MIN), lend("w", T0 - MIN), cur]), "loanStacking")).toBeUndefined();
    const { history } = nLenders(20);
    const del = ev({ verifierId: "swiftdrop", verifierCategory: "delivery" });
    expect(ruleScore(scoreEvent(del, [...history, del]), "loanStacking")).toBeUndefined();
  });
  it("same verifier id under a different category in history does not count as a lender", () => {
    const h = [lend("a", T0 - MIN), lend("b", T0 - MIN), lend("c", T0 - MIN), ev({ verifierId: "d", verifierCategory: "insurance", timestamp: T0 - MIN })];
    const cur = lend("e");
    expect(ruleScore(scoreEvent(cur, [...h, cur]), "loanStacking")).toBeUndefined();
  });
});

describe("impossible travel boundaries", () => {
  // Fixed city table: the nearest pairs around 300 km are Bengaluru-Chennai (~291) and Goa-Pune (~336).
  it("city pairs either side of 300 km", () => {
    expect(distanceKm("Bengaluru", "Chennai")!).toBeLessThan(300);
    expect(distanceKm("Goa", "Pune")!).toBeGreaterThan(300);
    const at = (city: string, m: number, src: VerificationEvent["geoSource"] = "verifier_site") => ev({ verifierId: city, geoHint: city, geoSource: src, timestamp: T0 - m * MIN });
    expect(scoreEvent(at("Chennai", 0), [at("Bengaluru", 5)]).hits).toEqual([]);
    expect(ruleScore(scoreEvent(at("Pune", 0), [at("Goa", 5)]), "impossibleTravel")).toBe(30);
  });
  it("29 min fires, exactly 30 fires (inclusive), 30 min + 1 ms and 31 min do not", () => {
    const cur = ev({ geoHint: "Delhi", geoSource: "verifier_site" });
    const prev = (ms: number) => ev({ verifierId: "p", geoHint: "Pune", geoSource: "verifier_site", timestamp: T0 - ms });
    expect(ruleScore(scoreEvent(cur, [prev(29 * MIN)]), "impossibleTravel")).toBe(30);
    expect(ruleScore(scoreEvent(cur, [prev(30 * MIN)]), "impossibleTravel")).toBe(30);
    expect(ruleScore(scoreEvent(cur, [prev(30 * MIN + 1)]), "impossibleTravel")).toBeUndefined();
    expect(ruleScore(scoreEvent(cur, [prev(31 * MIN)]), "impossibleTravel")).toBeUndefined();
  });
  it("pairing is scored by the weaker source in every combination; missing source counts as ip", () => {
    const srcs = ["verifier_site", "device_gps", "ip", undefined] as const;
    const val = (s: (typeof srcs)[number]) => (s === "ip" || s === undefined ? 10 : 30);
    for (const a of srcs) for (const b of srcs) {
      const cur = ev({ geoHint: "Delhi", geoSource: a });
      const prev = ev({ verifierId: "p", geoHint: "Pune", geoSource: b, timestamp: T0 - 10 * MIN });
      expect(ruleScore(scoreEvent(cur, [prev]), "impossibleTravel"), `${a}/${b}`).toBe(Math.min(val(a), val(b)));
    }
  });
  it("several far pairs: at most one hit, the strongest pair wins", () => {
    const cur = ev({ geoHint: "Delhi", geoSource: "verifier_site" });
    const h = [
      ev({ verifierId: "a", geoHint: "Pune", geoSource: "ip", timestamp: T0 - 5 * MIN }),
      ev({ verifierId: "b", geoHint: "Chennai", geoSource: "device_gps", timestamp: T0 - 6 * MIN }),
      ev({ verifierId: "c", geoHint: "Kolkata", geoSource: "ip", timestamp: T0 - 7 * MIN }),
    ];
    const r = scoreEvent(cur, h);
    expect(r.hits.filter((x) => x.rule === "impossibleTravel")).toHaveLength(1);
    expect(ruleScore(r, "impossibleTravel")).toBe(30);
    expect(r.alert).toBe(false);
  });
  it("no geoHint on the current event, or history row without a city: nothing", () => {
    expect(scoreEvent(ev(), [ev({ geoHint: "Delhi", geoSource: "verifier_site", timestamp: T0 - MIN })]).hits).toEqual([]);
    expect(scoreEvent(ev({ geoHint: "Delhi", geoSource: "verifier_site" }), [ev({ timestamp: T0 - MIN })]).hits).toEqual([]);
  });
});

describe("revoked replay", () => {
  it("fires on result revoked only (not rejected / error / expired / failed_seal), always block + critical", () => {
    for (const result of ["rejected", "error", "expired", "failed_seal", "bad_holder_proof", "bad_disclosure", "valid"] as const) {
      expect(scoreEvent(ev({ result }), []).block, result).toBe(false);
    }
    const r = scoreEvent(lend("x", T0, { result: "revoked" }), []);
    expect(r).toMatchObject({ block: true, severity: "critical", alert: true, score: 100 });
    expect(severityOf(0, true)).toBe("critical");
  });
});

describe("failed-seal probing boundaries", () => {
  const f = (ms: number, result: VerificationEvent["result"] = "failed_seal", id?: number) => ev({ result, timestamp: T0 - ms, id });
  it("2 → none, 3 → +30, many → still +30 once", () => {
    expect(scoreEvent(f(0), [f(MIN)]).hits).toEqual([]);
    expect(ruleScore(scoreEvent(f(0), [f(MIN), f(2 * MIN)]), "failedSealProbing")).toBe(30);
    const r = scoreEvent(f(0), Array.from({ length: 10 }, (_, i) => f((i + 1) * MIN)));
    expect(r.hits).toEqual([expect.objectContaining({ rule: "failedSealProbing", score: 30 })]);
  });
  it("window edge: 60 min inclusive, 60 min + 1 ms excluded", () => {
    expect(ruleScore(scoreEvent(f(0), [f(MIN), f(60 * MIN)]), "failedSealProbing")).toBe(30);
    expect(scoreEvent(f(0), [f(MIN), f(60 * MIN + 1)]).hits).toEqual([]);
  });
  it("mix of failure kinds counts; rejected / error / expired / revoked do not", () => {
    expect(ruleScore(scoreEvent(f(0, "bad_disclosure"), [f(MIN, "bad_holder_proof"), f(2 * MIN, "failed_seal")]), "failedSealProbing")).toBe(30);
    expect(ruleScore(scoreEvent(f(0), [f(MIN, "rejected"), f(2 * MIN, "error"), f(3 * MIN, "expired")]), "failedSealProbing")).toBeUndefined();
  });
  it("a different fingerprint's failures are not counted", () => {
    const other = (ms: number) => ({ ...f(ms), slipFingerprint: "B".repeat(43) });
    expect(scoreEvent(f(0), [other(MIN), other(2 * MIN)]).hits).toEqual([]);
  });
});

describe("fresh-slip burst boundaries", () => {
  const iat = T0 - 10 * MIN;
  const at = (id: string, msAfter: number, over: Partial<VerificationEvent> = {}) => ev({ verifierId: id, issuedAt: iat, timestamp: iat + msAfter, ...over });
  it("third verifier at exactly +10 min fires; at +10 min + 1 ms does not", () => {
    const h = [at("a", 0), at("b", MIN)];
    expect(ruleScore(scoreEvent(at("c", 10 * MIN), [...h, at("c", 10 * MIN)]), "freshSlipBurst")).toBe(20);
    expect(scoreEvent(at("c", 10 * MIN + 1), [...h]).hits).toEqual([]);
  });
  it("history before issuance (another slip reused fingerprint? clock skew) is not counted", () => {
    const h = [at("a", -MIN), at("b", -2 * MIN)];
    expect(scoreEvent(at("c", MIN), h).hits).toEqual([]);
  });
  it("current event before issuance (issuer clock ahead) does not fire", () => {
    expect(scoreEvent(at("c", -1), [at("a", -1), at("b", -1)]).hits).toEqual([]);
  });
  it("3 events from 2 verifiers: nothing", () => {
    expect(scoreEvent(at("a", 3 * MIN), [at("a", 0), at("b", MIN)]).hits).toEqual([]);
  });
});

describe("threshold and severity edges", () => {
  it("69 no alert, 70 alert high, 80 critical", () => {
    expect(severityOf(69)).toBe("low");
    expect(severityOf(70)).toBe("high");
    expect(severityOf(79)).toBe("high");
    expect(severityOf(80)).toBe("critical");
    expect(severityOf(0)).toBe("none");
    // 40 stacking + 30 probing = 70 exactly -> alert
    const fails = Array.from({ length: 4 }, (_, i) => lend(`l-${i}`, T0 - (i + 1) * MIN, { result: "failed_seal" }));
    const cur = lend("l-4", T0, { result: "failed_seal" });
    const r = scoreEvent(cur, [...fails, cur]);
    expect(r.score).toBe(70);
    expect(r).toMatchObject({ alert: true, severity: "high", block: false });
    // 40 stacking + 15 vpn + 10 ip travel = 65 -> no alert
    const h = [lend("a", T0 - MIN), lend("b", T0 - MIN), lend("c", T0 - MIN), lend("d", T0 - MIN, { geoHint: "Pune", geoSource: "ip" })];
    const c2 = lend("e", T0, { geoHint: "Delhi", geoSource: "ip", viaVpn: true });
    const r2 = scoreEvent(c2, [...h, c2]);
    expect(r2.score).toBe(65);
    expect(r2.alert).toBe(false);
  });
});

describe("POST /api/fraud/events handler: auth, caps, strict validation", () => {
  const TOKEN = "member-token-0123456789-abcdef-0123";
  const good = { slipFingerprint: FP, verifierId: "ext-lender", verifierCategory: "lending", result: "valid" };
  const deps = () => ({ store: memoryFraudStore(), memberToken: TOKEN as string | undefined, now: () => T0 });
  const post = (body: unknown, auth: string | null = `Bearer ${TOKEN}`, d = deps()) => handlePostEvent(typeof body === "string" ? body : JSON.stringify(body), auth, d);

  it("auth: unset/empty/short/spaced token = 503 even with a header; missing, wrong, prefix, suffix, extra part = 401; scheme case-insensitive", async () => {
    expect((await post(good, `Bearer ${TOKEN}`, { ...deps(), memberToken: undefined })).status).toBe(503);
    expect((await post(good, "Bearer ", { ...deps(), memberToken: "" })).status).toBe(503);
    // A token shorter than 32 characters could be guessed: the route stays off.
    const short = "x".repeat(31);
    expect((await post(good, `Bearer ${short}`, { ...deps(), memberToken: short })).status).toBe(503);
    // A configured token with whitespace could never be sent as one Bearer value: route off.
    expect((await post(good, `Bearer ${TOKEN}`, { ...deps(), memberToken: `${TOKEN} ${TOKEN}` })).status).toBe(503);
    for (const a of [null, "", "Bearer", `Bearer ${TOKEN.slice(0, -1)}`, `Bearer ${TOKEN}x`, `Basic ${TOKEN}`, `Bearer ${TOKEN} extra`, ` Bearer ${TOKEN}`, `Bearer${TOKEN}`]) {
      expect((await post(good, a)).status, String(a)).toBe(401);
    }
    // RFC 9110: the scheme is case-insensitive and whitespace between scheme and token may repeat.
    for (const a of [`bearer ${TOKEN}`, `BEARER ${TOKEN}`, `Bearer  ${TOKEN}`]) expect((await post(good, a)).status, a).toBe(201);
    expect((await post(good)).status).toBe(201);
  });
  it("rate limit runs before the token check, so failed guesses are throttled too", () => {
    expect(checkEventAccess(null, { memberToken: TOKEN, allow: () => false })?.status).toBe(429);
    expect(checkEventAccess("Bearer wrong", { memberToken: TOKEN, allow: () => false })?.status).toBe(429);
    expect(checkEventAccess("Bearer wrong", { memberToken: TOKEN, allow: () => true })?.status).toBe(401);
    expect(checkEventAccess(`Bearer ${TOKEN}`, { memberToken: TOKEN, allow: () => false })?.status).toBe(429);
    expect(checkEventAccess(`Bearer ${TOKEN}`, { memberToken: TOKEN, allow: () => true })).toBeNull();
  });
  it("size cap: exactly 2 KiB accepted by size, 2 KiB + 1 byte = 413 (counted in UTF-8 bytes)", async () => {
    const pad = (n: number) => JSON.stringify(good).slice(0, -1) + " ".repeat(n) + "}";
    const base = new TextEncoder().encode(pad(0)).length;
    expect((await post(pad(MAX_EVENT_BYTES - base))).status).toBe(201);
    expect((await post(pad(MAX_EVENT_BYTES - base + 1))).status).toBe(413);
    // multibyte: 700 x 3-byte chars < 2048 chars but > 2048 bytes
    expect((await post(JSON.stringify({ ...good, verifierId: "€".repeat(700) }))).status).toBe(413);
  });
  it("strict: non-objects, unknown keys (incl. __proto__ / timestamp / id), bad enums, bad types", async () => {
    const bad: unknown[] = [
      "null", "[]", "123", '"x"',
      '{"__proto__":{"x":1},"slipFingerprint":"' + FP + '","verifierId":"ext-lender","verifierCategory":"lending","result":"valid"}',
      { ...good, timestamp: T0 }, { ...good, id: 5 }, { ...good, claims: { name: "Ravi" } },
      { ...good, verifierCategory: "LENDING" }, { ...good, verifierCategory: "bank" }, { ...good, verifierCategory: undefined },
      { ...good, result: "Valid" }, { ...good, result: "toString" },
      { ...good, slipFingerprint: FP + "A" }, { ...good, slipFingerprint: FP.slice(1) + "+" }, { ...good, slipFingerprint: 1 },
      { ...good, verifierId: "A" }, { ...good, verifierId: "Ravi Kumar" }, { ...good, verifierId: "x" }, { ...good, verifierId: "-abc" }, { ...good, verifierId: "a".repeat(65) },
      { ...good, geoHint: "Pune" }, { ...good, geoSource: "ip" }, { ...good, geoHint: "pune", geoSource: "ip" },
      { ...good, geoHint: "__proto__", geoSource: "ip" }, { ...good, geoHint: "constructor", geoSource: "ip" }, { ...good, geoHint: "Pune", geoSource: "gps" },
      { ...good, geoHint: null, geoSource: null },
      { ...good, viaVpn: "true" }, { ...good, viaVpn: 1 },
      { ...good, issuedAt: "2026-12-01" }, { ...good, issuedAt: 1.5e12 + 0.5 }, { ...good, issuedAt: Date.UTC(2023, 11, 31) }, { ...good, issuedAt: T0 + 5 * MIN + 1 },
    ];
    for (const b of bad) {
      const d = deps();
      const r = await post(b, `Bearer ${TOKEN}`, d);
      expect(r.status, JSON.stringify(b)).toBe(400);
      expect(d.store.events).toHaveLength(0);
    }
  });
  it("accepts every documented enum and the edges of issuedAt", async () => {
    for (const result of ["valid", "failed_seal", "revoked", "expired", "bad_holder_proof", "bad_disclosure", "rejected", "error"]) expect((await post({ ...good, result })).status).toBe(201);
    for (const verifierCategory of ["lending", "delivery", "ride_hailing", "home_services", "insurance", "other"]) expect((await post({ ...good, verifierCategory })).status).toBe(201);
    expect((await post({ ...good, issuedAt: T0 + 5 * MIN })).status).toBe(201);
    expect((await post({ ...good, issuedAt: Date.UTC(2024, 0, 1) })).status).toBe(201);
    expect((await post({ ...good, viaVpn: false, geoHint: "Pune", geoSource: "device_gps" })).status).toBe(201);
  });
  it("stored row holds only allowed fields; no sent timestamp leaks in", async () => {
    const d = deps();
    await post({ ...good, geoHint: "Pune", geoSource: "ip", viaVpn: true, issuedAt: T0 - MIN }, `Bearer ${TOKEN}`, d);
    expect(Object.keys(d.store.events[0]).sort()).toEqual(["geoHint", "geoSource", "id", "issuedAt", "result", "slipFingerprint", "timestamp", "verifierCategory", "verifierId", "viaVpn"].sort());
    expect(d.store.events[0].timestamp).toBe(T0);
  });
  it("parseEvent never throws on hostile input", () => {
    const hostile = [undefined, null, 0, "", [], Object.create(null), { toString: 1 }, { slipFingerprint: { length: 43 } }];
    for (const h of hostile) expect(() => parseEvent(h, T0)).not.toThrow();
  });
});

describe("retention (30 days)", () => {
  it("memory store: strictly older than the cutoff is deleted; at the cutoff and newer is kept; their alerts follow", async () => {
    const store = memoryFraudStore();
    const now = T0;
    const cutoff = now - RETENTION_MS;
    for (const t of [cutoff - 1, cutoff, cutoff + 1, now]) await recordEvent(ev({ result: "revoked", timestamp: t }), store, { now: () => t });
    expect(store.alerts).toHaveLength(4);
    const counts = await store.deleteOlderThan(cutoff);
    expect(counts).toEqual({ events: 1, alerts: 1 });
    expect(store.events.map((e) => e.timestamp)).toEqual([cutoff, cutoff + 1, now]);
    expect(store.alerts).toHaveLength(3);
  });
  it("29 days old survives a sweep, 31 days old is deleted; sweep runs again only after an hour", async () => {
    const store = memoryFraudStore();
    const now = T0;
    await recordEvent(ev({ verifierId: "old", timestamp: now - 31 * 24 * 60 * MIN }), store, { now: () => now });
    await recordEvent(ev({ verifierId: "mid", timestamp: now - 29 * 24 * 60 * MIN }), store, { now: () => now });
    const sweep = { last: 0 };
    await recordEvent(ev({ verifierId: "new", timestamp: now }), store, { now: () => now, sweep });
    await new Promise((r) => setTimeout(r, 0));
    expect(store.events.map((e) => e.verifierId)).toEqual(["mid", "new"]);
    // inserted again, but the sweep clock says < 1 h: not deleted yet
    await recordEvent(ev({ verifierId: "old2", timestamp: now - 31 * 24 * 60 * MIN }), store, { now: () => now });
    const spy = vi.spyOn(store, "deleteOlderThan");
    await recordEvent(ev({ verifierId: "n2", timestamp: now }), store, { now: () => now + SWEEP_EVERY_MS - 1, sweep });
    expect(spy).not.toHaveBeenCalled();
    await recordEvent(ev({ verifierId: "n3", timestamp: now }), store, { now: () => now + SWEEP_EVERY_MS, sweep });
    expect(spy).toHaveBeenCalledWith(now + SWEEP_EVERY_MS - RETENTION_MS);
  });
  it("a failing sweep does not fail recording", async () => {
    const store = memoryFraudStore();
    const broken: FraudStore = { ...store, deleteOlderThan: async () => { throw new Error("db"); } };
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    await expect(recordEvent(ev(), broken, { now: () => T0, sweep: { last: 0 } })).resolves.toMatchObject({ eventId: 1 });
    await new Promise((r) => setTimeout(r, 0));
    err.mockRestore();
  });
  it("Supabase cleanup: deletes alerts then events with created_at < cutoff ISO, returns counts, throws on error", async () => {
    const calls: string[] = [];
    const client = {
      from(table: string) {
        return {
          delete(opts: unknown) {
            return {
              lt(col: string, v: string) {
                calls.push(`${table}:${JSON.stringify(opts)}:${col}<${v}`);
                return Promise.resolve({ error: null, count: table === "fraud_alerts" ? 2 : 5 });
              },
            };
          },
        };
      },
    };
    const cutoff = T0 - RETENTION_MS;
    expect(await deleteFraudRowsOlderThan(client as never, cutoff)).toEqual({ events: 5, alerts: 2 });
    const iso = new Date(cutoff).toISOString();
    expect(calls).toEqual([`fraud_alerts:{"count":"exact"}:created_at<${iso}`, `verification_events:{"count":"exact"}:created_at<${iso}`]);
    const failing = { from: () => ({ delete: () => ({ lt: () => Promise.resolve({ error: { message: "boom" }, count: null }) }) }) };
    await expect(deleteFraudRowsOlderThan(failing as never, cutoff)).rejects.toThrow(/boom/);
  });
});

// ---------- through /v/ ----------

const seed = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));
let issuerDb: MemoryIssuerStore;
let fraudDb: ReturnType<typeof memoryFraudStore>;
beforeAll(() => {
  process.env.ISSUER_ID = "did:web:issuer.qrypta.test";
  process.env.ISSUER_ED25519_SK = seed();
  process.env.ISSUER_MLDSA65_SK = seed();
  process.env.FRAUD_FINGERPRINT_KEY = seed();
});
beforeEach(() => {
  issuerDb = memoryIssuerStore();
  configureIssuerBackend({ store: issuerDb, registry: issuerDb, statusSource: issuerDb });
  fraudDb = memoryFraudStore();
  configureFraudBackend(fraudDb);
});
let ip = 0;
const req = (url: string, body: unknown) =>
  new NextRequest(url, { method: "POST", headers: { "content-type": "application/json", "x-forwarded-for": `10.66.${(++ip >> 8) & 255}.${ip & 255}` }, body: JSON.stringify(body) });
const params = (sessionId: string) => ({ params: Promise.resolve({ sessionId }) });

async function holder(types: ("AgeOver18" | "DrivingLicenceValid" | "IdentityVerified")[]) {
  const keys = generateHybridKeys();
  const pub = publicKeysToB64u(keys.pk) as { ed25519: string; mldsa65: string };
  const issuer = loadIssuerKeys(process.env);
  const claims = getWorker("ravi")!.claims;
  const slips = await issueSlips({ holder: pub, slips: types.map((type) => ({ type, claims: claims[type], ttlSeconds: 3600 })), workerRef: "ravi" }, { store: issuerDb, issuer: { id: issuer.id, sk: issuer.sk } });
  return { slips, signer: { publicKeys: pub, sign: async (m: Uint8Array) => hybridSign(m, keys.sk) } };
}
async function present(verifierId: string, h: Awaited<ReturnType<typeof holder>>, tamper?: (p: Presentation) => void, claimsOverride?: string[]) {
  const verifier = getVerifier(verifierId)!;
  const { POST: create } = await import("@/app/api/sessions/route");
  const v = await import("@/app/v/[sessionId]/route");
  const poll = await import("@/app/api/sessions/[sessionId]/route");
  const created = (await (await create(req("http://localhost/api/sessions", { verifierId, required: verifier.request }))).json()) as CreatedSession;
  const r = (await (await v.GET(new NextRequest(`http://localhost${created.path}`, { headers: { accept: "application/json" } }), params(created.sessionId))).json()) as PresentationRequest;
  const matches = matchRequest(r.required, h.slips as Slip[], h.signer.publicKeys);
  const p = await buildPresentation(r, matches.map((m) => ({ slip: m.slip!, disclosures: pickDisclosures(m.slip!, claimsOverride ?? m.requested.claims) })), h.signer);
  tamper?.(p);
  const res = await v.POST(req(`http://localhost${created.path}`, p), params(created.sessionId));
  const walletSees = await res.json();
  const polled = await (await poll.GET(new NextRequest(`http://localhost/api/sessions/${created.sessionId}`, { headers: { "x-poll-token": created.pollToken } }), params(created.sessionId))).json();
  return { status: res.status, walletSees, outcome: polled.outcome };
}

describe("/v/ fraud logging: privacy and verdict independence", () => {
  it("no claim values, names, Aadhaar digits or slip ids in stored events or alerts (even with extra disclosures sent)", async () => {
    const h = await holder(["IdentityVerified"]);
    // honest shares at 15 lenders -> critical alert
    for (let i = 1; i <= 15; i++) await present(`mocklender-${String(i).padStart(2, "0")}`, h);
    // a share that over-discloses (name, aadhaar) -> bad_disclosure, still logged without values
    const over = await present("mocklender-01", h, undefined, ["identityVerified", "name", "aadhaarMasked"]);
    expect(over.outcome.result).toBe("bad_disclosure");
    expect(fraudDb.alerts.length).toBeGreaterThan(0);
    const dump = JSON.stringify({ events: fraudDb.events, alerts: fraudDb.alerts, listed: await fraudDb.listAlerts(50) });
    for (const s of h.slips) expect(dump).not.toContain(s.id);
    for (const bad of ["Ravi", "Kumar", "4417", "XXXX", "2026-11-28", "identityVerified", "aadhaar", "MCWG"]) expect(dump, bad).not.toContain(bad);
    const allowed = new Set(["id", "slipFingerprint", "verifierId", "verifierCategory", "result", "geoHint", "geoSource", "viaVpn", "issuedAt", "timestamp"]);
    for (const e of fraudDb.events) for (const k of Object.keys(e)) expect(allowed.has(k), k).toBe(true);
    // the alert detail text holds no slip-specific values either
    for (const a of fraudDb.alerts) for (const hit of a.hits) expect(hit.detail).not.toMatch(/Ravi|4417/);
  });

  it("a hanging fraud log times out (4 s) and the verdict is unchanged; a late write is harmless", async () => {
    let calls = 0;
    configureFraudBackend({ ...memoryFraudStore(), insertEvent: () => { calls++; return new Promise<number>(() => {}); } });
    const h = await holder(["AgeOver18", "DrivingLicenceValid"]);
    const t = Date.now();
    const { walletSees, outcome } = await present("swiftdrop-delivery", h);
    expect(Date.now() - t).toBeGreaterThanOrEqual(3900);
    expect(walletSees).toEqual({ result: "valid", detail: expect.any(String) });
    expect(outcome).toMatchObject({ result: "valid", fraud: { status: "unavailable" } });
    expect(calls).toBe(1);
  }, 15_000);

  it("fraud log failure does not change a failing verdict either (revoked stays revoked; failed_seal stays failed_seal)", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    configureFraudBackend({ ...memoryFraudStore(), recentEvents: async () => { throw new Error("db down"); } });
    const h = await holder(["AgeOver18", "DrivingLicenceValid"]);
    const sealed = await present("swiftdrop-delivery", h, (p) => { p.slips[1].seal = { ...p.slips[1].seal, ed25519: p.slips[0].seal.ed25519 }; });
    expect(sealed.outcome).toMatchObject({ result: "failed_seal", fraud: { status: "unavailable" } });
    expect(sealed.walletSees.result).toBe("failed_seal");
    await issuerDb.revokeSlip(h.slips[0].id);
    issuerGlobals().publisher.invalidate("1");
    const rev = await present("swiftdrop-delivery", h);
    expect(rev.outcome).toMatchObject({ result: "revoked", fraud: { status: "unavailable" } });
    err.mockRestore();
  });

  it("missing FRAUD_FINGERPRINT_KEY: verdict unchanged, fraud unavailable, nothing stored", async () => {
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const saved = process.env.FRAUD_FINGERPRINT_KEY;
    delete process.env.FRAUD_FINGERPRINT_KEY;
    try {
      const h = await holder(["AgeOver18", "DrivingLicenceValid"]);
      const { outcome } = await present("swiftdrop-delivery", h);
      expect(outcome).toMatchObject({ result: "valid", fraud: { status: "unavailable" } });
      expect(fraudDb.events).toHaveLength(0);
    } finally {
      process.env.FRAUD_FINGERPRINT_KEY = saved;
      err.mockRestore();
    }
  });

  it("a key getter that throws makes the recorder resolve unavailable (never rejects)", async () => {
    const { handlePresent } = await import("@/lib/presentation/session-handler");
    const recorder = createFraudRecorder({ store: memoryFraudStore(), key: () => { throw new Error("sync key failure"); } });
    // recorder itself must not throw
    await expect(recorder([{ slipId: "x", result: "valid" }], { id: "v", category: "other" })).resolves.toEqual({ status: "unavailable" });
    expect(typeof handlePresent).toBe("function");
  });

  it("revoked replay through /v/: verifier poll shows block-level critical alert, wallet response has no fraud field", async () => {
    const h = await holder(["IdentityVerified"]);
    await issuerDb.revokeSlip(h.slips[0].id);
    issuerGlobals().publisher.invalidate("1");
    const { walletSees, outcome } = await present("mocklender-03", h);
    expect(walletSees).not.toHaveProperty("fraud");
    expect(outcome.result).toBe("revoked");
    expect(outcome.fraud).toMatchObject({ status: "ok", alert: true, severity: "critical" });
    expect(fraudDb.events[0]).toMatchObject({ result: "revoked", verifierCategory: "lending" });
    expect(fraudDb.events[0].geoHint).toBeUndefined(); // online lender: no location
  });
});
