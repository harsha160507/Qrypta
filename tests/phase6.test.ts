// Phase 6: fraud layer. One test per rule (incl. 5 vs 15 stacking and weak IP vs strong site
// travel), the log/recorder, per-slip outcomes, and the routes: stacking at 15 mock lenders
// and revoked replay through /v/, the external event intake, the operator's alerts list.
import { describe, it, expect, beforeAll, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { toB64u } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridSign, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { parseFingerprintKey, slipFingerprint } from "@/lib/fraud/fingerprint";
import { distanceKm } from "@/lib/fraud/geo";
import { handleListAlerts, handlePostEvent, parseEvent } from "@/lib/fraud/handlers";
import { memoryFraudStore, recordEvent, RETENTION_MS, summarize, type FraudStore } from "@/lib/fraud/log";
import { createFraudRecorder } from "@/lib/fraud/recorder";
import { ALERT_THRESHOLD, scoreEvent, type VerificationEvent } from "@/lib/fraud/rules";
import { configureFraudBackend } from "@/lib/fraud/server";
import { getWorker } from "@/lib/issuer/mock-workers";
import { loadIssuerKeys } from "@/lib/issuer/keys";
import { buildPresentation, matchRequest, pickDisclosures } from "@/lib/presentation/build";
import { slipOutcomes, type CreatedSession } from "@/lib/presentation/session-handler";
import { getVerifier, LISTED_VERIFIERS, MOCK_LENDER_COUNT } from "@/lib/presentation/verifiers";
import type { VerifyOutcome } from "@/lib/presentation/verify";
import { issueSlips } from "@/lib/slips/issue";
import { memoryIssuerStore, type MemoryIssuerStore } from "@/lib/slips/registry";
import { configureIssuerBackend, issuerGlobals } from "@/lib/slips/server";
import type { Presentation, PresentationRequest, Slip } from "@/lib/types/slip";

const MIN = 60_000;
const T0 = Date.UTC(2026, 11, 14, 10, 0, 0);
const FP = "A".repeat(43);
const OPERATOR_TOKEN = "phase6-operator-token-".padEnd(40, "x");

const ev = (over: Partial<VerificationEvent> = {}): VerificationEvent => ({
  slipFingerprint: FP,
  verifierId: "v1",
  verifierCategory: "delivery",
  result: "valid",
  timestamp: T0,
  ...over,
});
/** n events at n distinct lenders, one a minute ending at T0 (the last is the "current" one). */
const lenders = (n: number) => Array.from({ length: n }, (_, i) => ev({ verifierId: `lender-${i}`, verifierCategory: "lending", timestamp: T0 - (n - 1 - i) * MIN }));
const rules = (r: ReturnType<typeof scoreEvent>) => r.hits.map((h) => h.rule);

describe("fingerprint", () => {
  const key = crypto.getRandomValues(new Uint8Array(32));
  it("is a keyed HMAC-SHA-256: deterministic, 43 chars, depends on the key and the id", () => {
    const a = slipFingerprint("slip-1", key);
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(slipFingerprint("slip-1", key)).toBe(a);
    expect(slipFingerprint("slip-2", key)).not.toBe(a);
    expect(slipFingerprint("slip-1", crypto.getRandomValues(new Uint8Array(32)))).not.toBe(a);
    expect(a).not.toContain("slip-1");
  });
  it("refuses short or malformed keys", () => {
    expect(() => slipFingerprint("x", new Uint8Array(16))).toThrow();
    expect(() => parseFingerprintKey(undefined)).toThrow(/not set/);
    expect(() => parseFingerprintKey("not base64!")).toThrow(/base64url/);
    expect(() => parseFingerprintKey(toB64u(new Uint8Array(16)))).toThrow(/32 bytes/);
    expect(parseFingerprintKey(toB64u(key))).toEqual(key);
  });
});

describe("rule: loan stacking", () => {
  it("4 lenders: nothing; 5: +40 (warn, no alert)", () => {
    const four = lenders(4);
    expect(scoreEvent(four[3], four).hits).toEqual([]);
    const five = lenders(5);
    const r = scoreEvent(five[4], five);
    expect(rules(r)).toEqual(["loanStacking"]);
    expect(r.score).toBe(40);
    expect(r.alert).toBe(false);
  });
  it("14 lenders stay at +40; 15 is critical +80 and alerts", () => {
    const l14 = lenders(14);
    expect(scoreEvent(l14[13], l14).score).toBe(40);
    const l15 = lenders(15);
    const r = scoreEvent(l15[14], l15);
    expect(r.hits).toEqual([expect.objectContaining({ rule: "loanStacking", score: 80, name: "Loan stacking" })]);
    expect(r.alert).toBe(true);
    expect(r.severity).toBe("critical");
    expect(r.hits[0].detail).toMatch(/15 distinct lending verifiers/);
  });
  it("counts distinct lenders only, within 60 min, and only when the new event is at a lender", () => {
    const same = Array.from({ length: 10 }, (_, i) => ev({ verifierId: "lender-x", verifierCategory: "lending", timestamp: T0 - i * MIN }));
    expect(scoreEvent(same[0], same).hits).toEqual([]);
    const old = lenders(5).map((e, i) => (i < 4 ? { ...e, timestamp: T0 - 61 * MIN } : e));
    expect(scoreEvent(old[4], old).hits).toEqual([]);
    const delivery = ev({ verifierId: "d", verifierCategory: "delivery" });
    expect(scoreEvent(delivery, [...lenders(5).slice(0, 4), delivery]).hits).toEqual([]);
    const nonLending = [...lenders(4).slice(0, 3).map((e) => ({ ...e, verifierCategory: "delivery" as const })), ...lenders(2)];
    expect(scoreEvent(nonLending[4], nonLending).hits).toEqual([]);
  });
  it("ignores other fingerprints", () => {
    const l = lenders(5);
    const other = l.slice(0, 4).map((e) => ({ ...e, slipFingerprint: "B".repeat(43) }));
    expect(scoreEvent(l[4], [...other, l[4]]).hits).toEqual([]);
  });
  it("15 concurrent lender events inserted out of order: the last one recorded is critical", async () => {
    const store = memoryFraudStore();
    // Stamped T0..T0+14 s, but inserted newest stamp first (network jitter).
    const evs = Array.from({ length: 15 }, (_, i) => ev({ verifierId: `lender-${i}`, verifierCategory: "lending", timestamp: T0 + i * 1000 })).reverse();
    let last;
    for (const e of evs) last = await recordEvent(e, store, { now: () => T0 + 20_000 });
    expect(last!.severity).toBe("critical");
    expect(last!.hits.find((h) => h.rule === "loanStacking")?.score).toBe(80);
  });
  it("counts concurrent rows stamped slightly later (inserts land in any order)", () => {
    const l = lenders(5);
    const t = l[4].timestamp;
    const later = l.slice(0, 4).map((e, i) => ({ ...e, timestamp: t + (i + 1) * 1000 }));
    expect(scoreEvent(l[4], [...later, l[4]]).hits.map((h) => h.rule)).toEqual(["loanStacking"]);
    // Rows a whole window away on either side do not count.
    const far = l.slice(0, 4).map((e, i) => ({ ...e, timestamp: t + 61 * MIN + i }));
    expect(scoreEvent(l[4], [...far, l[4]]).hits).toEqual([]);
  });
});

describe("rule: revoked replay", () => {
  it("+100, alert, critical, block", () => {
    const r = scoreEvent(ev({ result: "revoked" }), []);
    expect(r.hits).toEqual([expect.objectContaining({ rule: "revokedReplay", name: "Revoked replay", score: 100 })]);
    expect(r).toMatchObject({ score: 100, alert: true, severity: "critical", block: true });
  });
  it("an outage logged as error does not fire it", () => {
    expect(scoreEvent(ev({ result: "error" }), []).hits).toEqual([]);
  });
});

describe("rule: impossible travel", () => {
  const pune = (src: VerificationEvent["geoSource"], t = T0 - 20 * MIN) => ev({ verifierId: "a", geoHint: "Pune", geoSource: src, timestamp: t });
  const delhi = (src: VerificationEvent["geoSource"]) => ev({ verifierId: "b", geoHint: "Delhi", geoSource: src });
  it("strong: verifier site to verifier site, >300 km in 20 min: +30", () => {
    const r = scoreEvent(delhi("verifier_site"), [pune("verifier_site")]);
    expect(r.hits).toEqual([expect.objectContaining({ rule: "impossibleTravel", score: 30 })]);
    expect(r.alert).toBe(false); // supporting only
  });
  it("weak: IP on either side scores only +10 (the weaker source counts)", () => {
    expect(scoreEvent(delhi("ip"), [pune("ip")]).score).toBe(10);
    expect(scoreEvent(delhi("verifier_site"), [pune("ip")]).score).toBe(10);
    expect(scoreEvent(delhi("device_gps"), [pune("verifier_site")]).score).toBe(30);
  });
  it("no hit when close (Pune-Mumbai), slow (> 30 min), same city, or unknown city", () => {
    expect(distanceKm("Pune", "Mumbai")!).toBeLessThan(300);
    expect(distanceKm("Pune", "Delhi")!).toBeGreaterThan(300);
    expect(scoreEvent(ev({ geoHint: "Mumbai", geoSource: "verifier_site" }), [pune("verifier_site")]).hits).toEqual([]);
    expect(scoreEvent(delhi("verifier_site"), [pune("verifier_site", T0 - 31 * MIN)]).hits).toEqual([]);
    expect(scoreEvent(ev({ geoHint: "Pune", geoSource: "verifier_site" }), [pune("verifier_site")]).hits).toEqual([]);
    expect(scoreEvent(ev({ geoHint: "Atlantis", geoSource: "verifier_site" }), [pune("verifier_site")]).hits).toEqual([]);
  });
});

describe("rule: network masking", () => {
  it("+15 when the verifier saw a VPN / proxy / data-centre address", () => {
    expect(scoreEvent(ev({ viaVpn: true }), []).hits).toEqual([expect.objectContaining({ rule: "networkMasking", score: 15 })]);
    expect(scoreEvent(ev({ viaVpn: false }), []).hits).toEqual([]);
  });
});

describe("rule: fresh-slip burst", () => {
  const issuedAt = T0 - 8 * MIN;
  const at = (id: string, minAfter: number) => ev({ verifierId: id, issuedAt, timestamp: issuedAt + minAfter * MIN });
  it("3 distinct verifiers within 10 min of issuance: +20", () => {
    const h = [at("a", 1), at("b", 3), at("c", 8)];
    expect(scoreEvent(h[2], h).hits).toEqual([expect.objectContaining({ rule: "freshSlipBurst", score: 20 })]);
  });
  it("2 verifiers, a repeat of one, a third after 10 min, or no issuance time: nothing", () => {
    expect(scoreEvent(at("b", 3), [at("a", 1), at("b", 3)]).hits).toEqual([]);
    expect(scoreEvent(at("a", 5), [at("a", 1), at("b", 3), at("a", 5)]).hits).toEqual([]);
    expect(scoreEvent(at("c", 11), [at("a", 1), at("b", 3), at("c", 11)]).hits).toEqual([]);
    const noIat = ev({ verifierId: "c" });
    expect(scoreEvent(noIat, [at("a", 1), at("b", 3)]).hits).toEqual([]);
  });
});

describe("rule: failed-seal probing", () => {
  const fail = (m: number, result: VerificationEvent["result"] = "failed_seal") => ev({ result, timestamp: T0 - m * MIN });
  it("3 failed verifications of one fingerprint in an hour: +30", () => {
    const h = [fail(20), fail(10, "bad_holder_proof"), fail(0)];
    expect(scoreEvent(h[2], h).hits).toEqual([expect.objectContaining({ rule: "failedSealProbing", score: 30 })]);
  });
  it("2 failures, older failures, or a valid current event: nothing", () => {
    const now = fail(0);
    expect(scoreEvent(now, [fail(10), now]).hits).toEqual([]);
    expect(scoreEvent(now, [fail(70), fail(65), now]).hits).toEqual([]);
    // the current event's own stored row (same id) is not counted twice
    expect(scoreEvent({ ...now, id: 7 }, [fail(10), { ...now, id: 7 }]).hits).toEqual([]);
    expect(scoreEvent(ev(), [fail(10), fail(5)]).hits).toEqual([]);
    // expired / revoked / rejected are not probing
    expect(scoreEvent(fail(0, "expired"), [fail(10, "expired"), fail(5, "rejected")]).hits).toEqual([]);
  });
});

describe("combined score", () => {
  it("rules add up; threshold is 70", () => {
    const l = lenders(5).map((e, i) => (i === 4 ? { ...e, viaVpn: true, result: "failed_seal" as const } : { ...e, result: "failed_seal" as const }));
    const r = scoreEvent(l[4], l);
    expect(rules(r).sort()).toEqual(["failedSealProbing", "loanStacking", "networkMasking"]);
    expect(r.score).toBe(85);
    expect(r.alert).toBe(r.score >= ALERT_THRESHOLD);
    expect(r.severity).toBe("critical");
  });
});

describe("fraud log", () => {
  it("records, scores against stored history and writes an alert only at >= 70", async () => {
    const store = memoryFraudStore();
    for (const e of lenders(14)) expect((await recordEvent(e, store)).alert).toBe(false);
    expect(store.alerts).toHaveLength(0);
    const r = await recordEvent(ev({ verifierId: "lender-14", verifierCategory: "lending", timestamp: T0 + MIN }), store);
    expect(r).toMatchObject({ alert: true, score: 80, severity: "critical" });
    expect(store.alerts).toHaveLength(1);
    const [a] = await store.listAlerts(10);
    expect(a.event).toMatchObject({ verifierId: "lender-14", verifierCategory: "lending", result: "valid" });
    expect(a.event).not.toHaveProperty("slipFingerprint");
  });
  it("retention: the sweep deletes rows older than 30 days, at most once an hour", async () => {
    const store = memoryFraudStore();
    let now = T0;
    await recordEvent(ev({ result: "revoked", timestamp: now }), store, { now: () => now });
    now += RETENTION_MS + MIN;
    const sweep = { last: 0 };
    await recordEvent(ev({ timestamp: now }), store, { now: () => now, sweep });
    await new Promise((r) => setTimeout(r, 0));
    expect(store.events).toHaveLength(1);
    expect(store.alerts).toHaveLength(0);
    expect(sweep.last).toBe(now);
  });
  it("summarize keeps the highest score and merges hits", () => {
    const s = summarize([scoreEvent(ev({ viaVpn: true }), []), scoreEvent(ev({ result: "revoked" }), [])]);
    expect(s).toMatchObject({ status: "ok", score: 100, alert: true, severity: "critical" });
    if (s.status === "ok") expect(s.hits.map((h) => h.rule)).toEqual(["revokedReplay", "networkMasking"]);
  });
  it("the recorder fingerprints with the key, adds the site, and never throws", async () => {
    const store = memoryFraudStore();
    const key = crypto.getRandomValues(new Uint8Array(32));
    const rec = createFraudRecorder({ store, key: () => key, now: () => T0 });
    const out = await rec([{ slipId: "slip-1", result: "valid", issuedAt: T0 - MIN }], { id: "swiftdrop-delivery", category: "delivery", site: "Pune" });
    expect(out).toMatchObject({ status: "ok", alert: false });
    expect(store.events[0]).toMatchObject({ slipFingerprint: slipFingerprint("slip-1", key), geoHint: "Pune", geoSource: "verifier_site", issuedAt: T0 - MIN });
    expect(JSON.stringify(store.events)).not.toContain("slip-1");

    const broken: FraudStore = { ...store, insertEvent: async () => { throw new Error("db down"); } };
    expect(await createFraudRecorder({ store: broken, key: () => key })([{ slipId: "x", result: "valid" }], { id: "v", category: "other" })).toEqual({ status: "unavailable" });
    const noKey = createFraudRecorder({ store, key: () => parseFingerprintKey(undefined) });
    expect(await noKey([{ slipId: "x", result: "valid" }], { id: "v", category: "other" })).toEqual({ status: "unavailable" });
    const slow: FraudStore = { ...store, insertEvent: () => new Promise(() => {}) };
    expect(await createFraudRecorder({ store: slow, key: () => key, timeoutMs: 20 })([{ slipId: "x", result: "valid" }], { id: "v", category: "other" })).toEqual({ status: "unavailable" });
  });
});

describe("slipOutcomes (one event per presented slip)", () => {
  const body = (iat: number) => ({ iat }) as unknown as Presentation["slips"][number]["body"];
  const p = { slips: [{ body: body(100) }, { body: body(200) }] } as unknown as Presentation;
  const v = (o: Partial<VerifyOutcome>): VerifyOutcome => ({ result: "valid", detail: "", checks: [], claims: {}, slipIds: ["s0", "s1"], ...o });
  it("valid: both valid with issuedAt", () => {
    expect(slipOutcomes(p, v({}))).toEqual([{ slipId: "s0", result: "valid", issuedAt: 100_000 }, { slipId: "s1", result: "valid", issuedAt: 200_000 }]);
  });
  it("a revoked slip is blamed alone; its partner is 'rejected'", () => {
    expect(slipOutcomes(p, v({ result: "revoked", failedSlip: 1 })).map((o) => o.result)).toEqual(["rejected", "revoked"]);
  });
  it("a failed seal: no issuedAt from that slip or later ones", () => {
    expect(slipOutcomes(p, v({ result: "failed_seal", failedSlip: 0 }))).toEqual([{ slipId: "s0", result: "failed_seal" }, { slipId: "s1", result: "rejected" }]);
  });
  it("holder proof failures blame every slip; an unreadable status list is 'error', never 'revoked'", () => {
    expect(slipOutcomes(p, v({ result: "bad_holder_proof" })).map((o) => o.result)).toEqual(["bad_holder_proof", "bad_holder_proof"]);
    expect(slipOutcomes(p, v({ result: "revoked", failedSlip: 0, statusUnavailable: true })).map((o) => o.result)).toEqual(["error", "error"]);
  });
});

// ---------- routes ----------

const seed = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));
let issuerDb: MemoryIssuerStore;
let fraudDb: ReturnType<typeof memoryFraudStore>;

beforeAll(() => {
  process.env.ISSUER_ID = "did:web:issuer.qrypta.test";
  process.env.ISSUER_ED25519_SK = seed();
  process.env.ISSUER_MLDSA65_SK = seed();
  process.env.FRAUD_FINGERPRINT_KEY = seed();
  process.env.OPERATOR_TOKEN = OPERATOR_TOKEN; // phase 8: the alerts route needs the operator token
});
beforeEach(() => {
  issuerDb = memoryIssuerStore();
  configureIssuerBackend({ store: issuerDb, registry: issuerDb, statusSource: issuerDb });
  fraudDb = memoryFraudStore();
  configureFraudBackend(fraudDb);
});

let ip = 0;
const post = (url: string, body: unknown, headers: Record<string, string> = {}) =>
  new NextRequest(url, { method: "POST", headers: { "content-type": "application/json", "x-forwarded-for": `10.6.${(++ip >> 8) & 255}.${ip & 255}`, ...headers }, body: typeof body === "string" ? body : JSON.stringify(body) });
const params = (sessionId: string) => ({ params: Promise.resolve({ sessionId }) });

/** A throwaway holder (Node-side keys) and slips sealed by the env issuer keys, stored in the memory issuer db. */
async function holderWithSlips(types: ("AgeOver18" | "DrivingLicenceValid" | "IdentityVerified")[]) {
  const keys = generateHybridKeys();
  const holder = publicKeysToB64u(keys.pk) as { ed25519: string; mldsa65: string };
  const issuer = loadIssuerKeys(process.env);
  const claims = getWorker("ravi")!.claims;
  const slips = await issueSlips(
    { holder, slips: types.map((type) => ({ type, claims: claims[type], ttlSeconds: 3600 })), workerRef: "ravi" },
    { store: issuerDb, issuer: { id: issuer.id, sk: issuer.sk } },
  );
  return { slips, signer: { publicKeys: holder, sign: async (m: Uint8Array) => hybridSign(m, keys.sk) } };
}

async function present(verifierId: string, h: Awaited<ReturnType<typeof holderWithSlips>>, tamper?: (p: Presentation) => void) {
  const verifier = getVerifier(verifierId)!;
  const { POST: create } = await import("@/app/api/sessions/route");
  const v = await import("@/app/v/[sessionId]/route");
  const poll = await import("@/app/api/sessions/[sessionId]/route");
  const created = (await (await create(post("http://localhost/api/sessions", { verifierId, required: verifier.request }))).json()) as CreatedSession;
  const req = (await (await v.GET(new NextRequest(`http://localhost${created.path}`, { headers: { accept: "application/json" } }), params(created.sessionId))).json()) as PresentationRequest;
  const matches = matchRequest(req.required, h.slips as Slip[], h.signer.publicKeys);
  const p = await buildPresentation(req, matches.map((m) => ({ slip: m.slip!, disclosures: pickDisclosures(m.slip!, m.requested.claims) })), h.signer);
  tamper?.(p);
  const res = await v.POST(post(`http://localhost${created.path}`, p), params(created.sessionId));
  expect(res.status).toBe(200);
  const walletSees = await res.json();
  const polled = await (await poll.GET(new NextRequest(`http://localhost/api/sessions/${created.sessionId}`, { headers: { "x-poll-token": created.pollToken } }), params(created.sessionId))).json();
  return { walletSees, outcome: polled.outcome };
}

describe("fraud events from /v/ (in process)", () => {
  it("a valid share logs one fingerprinted row per slip with the verifier site; the wallet never sees the score", async () => {
    const h = await holderWithSlips(["AgeOver18", "DrivingLicenceValid"]);
    const { walletSees, outcome } = await present("swiftdrop-delivery", h);
    expect(walletSees).toEqual({ result: "valid", detail: expect.any(String) });
    expect(outcome.fraud).toMatchObject({ status: "ok", alert: false });
    expect(fraudDb.events).toHaveLength(2);
    const key = parseFingerprintKey(process.env.FRAUD_FINGERPRINT_KEY);
    expect(fraudDb.events.map((e) => e.slipFingerprint).sort()).toEqual(h.slips.map((s) => slipFingerprint(s.id, key)).sort());
    expect(fraudDb.events[0]).toMatchObject({ verifierId: "swiftdrop-delivery", verifierCategory: "delivery", result: "valid", geoHint: "Pune", geoSource: "verifier_site" });
    const logged = JSON.stringify(fraudDb.events);
    for (const s of h.slips) expect(logged).not.toContain(s.id);
    expect(logged).not.toMatch(/Ravi|ageOver18|licenceValid/);
  });

  it("demo step 0: one slip at 15 mock lenders in a minute raises a critical loan-stacking alert", async () => {
    const h = await holderWithSlips(["IdentityVerified"]);
    let last;
    for (let i = 1; i <= MOCK_LENDER_COUNT; i++) {
      last = await present(`mocklender-${String(i).padStart(2, "0")}`, h);
      expect(last.walletSees.result).toBe("valid");
      if (i < MOCK_LENDER_COUNT) expect(last.outcome.fraud.alert).toBe(false);
    }
    expect(last!.outcome.fraud).toMatchObject({ status: "ok", alert: true, severity: "critical" });
    expect(last!.outcome.fraud.hits.map((x: { rule: string }) => x.rule)).toContain("loanStacking");
    const { GET } = await import("@/app/api/fraud/alerts/route");
    const body = await (await GET(new NextRequest("http://localhost/api/fraud/alerts", { headers: { authorization: `Bearer ${OPERATOR_TOKEN}` } }))).json();
    expect(body.alerts[0]).toMatchObject({ severity: "critical", fingerprint: expect.stringMatching(/^[A-Za-z0-9_-]{12}$/) });
    expect(body.alerts[0].hits[0]).toMatchObject({ name: "Loan stacking", score: 80 });
    expect(body.alerts[0].event).toMatchObject({ verifierId: "mocklender-15", verifierCategory: "lending", result: "valid" });
    expect(JSON.stringify(body)).not.toContain(h.slips[0].id);
    expect(JSON.stringify(body)).not.toContain("slipFingerprint");
  });

  it("demo step 6: replaying a revoked slip raises 'Revoked replay' (critical) on the verifier screen and the operator list", async () => {
    const h = await holderWithSlips(["AgeOver18", "DrivingLicenceValid"]);
    await issuerDb.revokeSlip(h.slips[0].id);
    issuerGlobals().publisher.invalidate("1");
    const { outcome } = await present("swiftdrop-delivery", h);
    expect(outcome.result).toBe("revoked");
    expect(outcome.fraud).toMatchObject({ status: "ok", alert: true, severity: "critical", score: 100 });
    expect(outcome.fraud.hits[0]).toMatchObject({ rule: "revokedReplay", name: "Revoked replay" });
    // Only the revoked slip is blamed; its live partner is logged as "rejected".
    expect(fraudDb.events.map((e) => e.result).sort()).toEqual(["rejected", "revoked"]);
    const { GET } = await import("@/app/api/fraud/alerts/route");
    const body = await (await GET(new NextRequest("http://localhost/api/fraud/alerts", { headers: { authorization: `Bearer ${OPERATOR_TOKEN}` } }))).json();
    expect(body.alerts[0].hits[0].name).toBe("Revoked replay");
  });

  it("a stripped seal is logged as failed_seal against the real slip's fingerprint; three in an hour is probing", async () => {
    const h = await holderWithSlips(["IdentityVerified"]);
    const strip = (p: Presentation) => {
      p.slips[0].seal = { ...p.slips[0].seal, mldsa65: p.slips[0].seal.ed25519 };
    };
    for (let i = 0; i < 3; i++) {
      const { outcome } = await present(`mocklender-0${i + 1}`, h, strip);
      expect(outcome.result).toBe("failed_seal");
    }
    const key = parseFingerprintKey(process.env.FRAUD_FINGERPRINT_KEY);
    expect(new Set(fraudDb.events.map((e) => e.slipFingerprint))).toEqual(new Set([slipFingerprint(h.slips[0].id, key)]));
    expect(fraudDb.events.every((e) => e.result === "failed_seal" && e.issuedAt === undefined)).toBe(true);
    const [last] = await fraudDb.listEvents(1);
    expect(scoreEvent(last, fraudDb.events).hits.map((x) => x.rule)).toContain("failedSealProbing");
  });

  it("a fraud log outage does not change the verdict", async () => {
    configureFraudBackend({ ...memoryFraudStore(), insertEvent: async () => { throw new Error("db down"); } });
    const h = await holderWithSlips(["AgeOver18", "DrivingLicenceValid"]);
    const { walletSees, outcome } = await present("swiftdrop-delivery", h);
    expect(walletSees.result).toBe("valid");
    expect(outcome).toMatchObject({ result: "valid", fraud: { status: "unavailable" } });
  });

  it("the mock lenders are not offered on /verify, and a session may still only ask for their own fact", async () => {
    expect(LISTED_VERIFIERS.some((v) => v.id.startsWith("mocklender-"))).toBe(false);
    const { POST } = await import("@/app/api/sessions/route");
    const res = await POST(post("http://localhost/api/sessions", { verifierId: "mocklender-01", required: [{ type: "IdentityVerified", claims: ["name"] }] }));
    expect(res.status).toBe(400);
  });
});

describe("POST /api/fraud/events (external member verifiers)", () => {
  const TOKEN = "member-token-for-tests-0123456789";
  const good = { slipFingerprint: FP, verifierId: "other-lender", verifierCategory: "lending", result: "valid" };
  const call = async (body: unknown, headers: Record<string, string> = {}) => {
    const { POST } = await import("@/app/api/fraud/events/route");
    return POST(post("http://localhost/api/fraud/events", body, headers));
  };
  const auth = { authorization: `Bearer ${TOKEN}` };

  it("disabled without FRAUD_MEMBER_TOKEN (503); wrong or missing token 401", async () => {
    delete process.env.FRAUD_MEMBER_TOKEN;
    expect((await call(good, auth)).status).toBe(503);
    process.env.FRAUD_MEMBER_TOKEN = TOKEN;
    expect((await call(good)).status).toBe(401);
    expect((await call(good, { authorization: "Bearer nope" })).status).toBe(401);
  });

  it("415 non-JSON, 413 large, 400 malformed or unknown fields, 201 scored", async () => {
    process.env.FRAUD_MEMBER_TOKEN = TOKEN;
    expect((await call(good, { ...auth, "content-type": "text/plain" })).status).toBe(415);
    expect((await call({ ...good, pad: "x".repeat(3000) }, auth)).status).toBe(413);
    expect((await call("{", auth)).status).toBe(400);
    expect((await call({ ...good, name: "Ravi" }, auth)).status).toBe(400);
    expect((await call({ ...good, slipFingerprint: "short" }, auth)).status).toBe(400);
    expect((await call({ ...good, geoHint: "12 MG Road, Pune", geoSource: "ip" }, auth)).status).toBe(400);
    expect((await call({ ...good, result: "fine" }, auth)).status).toBe(400);
    const res = await call({ ...good, result: "revoked", geoHint: "Pune", geoSource: "ip", viaVpn: true }, auth);
    expect(res.status).toBe(201);
    expect(await res.json()).toMatchObject({ alert: true, score: 115, severity: "critical", block: true });
    expect(fraudDb.alerts).toHaveLength(1);
  });

  it("the server clock is used, never a sent timestamp", () => {
    const r = parseEvent({ ...good, timestamp: 1 }, T0);
    expect(r.ok).toBe(false);
    const ok = parseEvent(good, T0);
    expect(ok.ok && ok.value.timestamp).toBe(T0);
    expect(parseEvent({ ...good, issuedAt: T0 + 60 * MIN }, T0).ok).toBe(false);
  });

  it("handlers report store failures as 500 without detail", async () => {
    const broken: FraudStore = { ...memoryFraudStore(), insertEvent: async () => { throw new Error("secret db detail"); }, listAlerts: async () => { throw new Error("x"); } };
    const r = await handlePostEvent(JSON.stringify(good), `Bearer ${TOKEN}`, { store: broken, memberToken: TOKEN });
    expect(r).toEqual({ status: 500, body: { error: "fraud log unavailable" } });
    expect((await handleListAlerts({ store: broken })).status).toBe(500);
  });
});
