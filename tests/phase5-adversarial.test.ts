// Phase 5 adversarial tests (independent tester pass): revocation, status list, income
// slip issuance/refresh, optional facts. Complements tests/phase5.test.ts.
import { describe, it, expect, beforeAll } from "vitest";
import { NextRequest } from "next/server";
import { canonicalize } from "@/lib/crypto/canonical";
import { toB64u, utf8 } from "@/lib/crypto/encoding";
import { hybridSign } from "@/lib/crypto/hybrid";
import { getWorkerIncome } from "@/lib/issuer/mock-transactions";
import { getWorker } from "@/lib/issuer/mock-workers";
import { loadIssuerKeys, type IssuerKeys } from "@/lib/issuer/keys";
import { buildPresentation, matchRequest, pickDisclosures } from "@/lib/presentation/build";
import { getVerifier, LENDER_FY } from "@/lib/presentation/verifiers";
import { verifyPresentation, type VerifyContext } from "@/lib/presentation/verify";
import { decodeDisclosure, makeDisclosure } from "@/lib/sd/disclosure";
import { buildIncomeClaims, fyToDateBand, incomeBand, incomeClaimNames, monthlyIncome, type Credit } from "@/lib/slips/income";
import { handleIncomeRefresh, type RefreshDeps } from "@/lib/slips/income-refresh";
import { issueSlips } from "@/lib/slips/issue";
import { handleIssue, type IssueDeps } from "@/lib/slips/issue-handler";
import { memoryIssuerStore, type MemoryIssuerStore } from "@/lib/slips/registry";
import { handleRevoke } from "@/lib/slips/revoke-handler";
import { configureIssuerBackend } from "@/lib/slips/server";
import { compress, createList, decompress, isRevoked as bitIsRevoked } from "@/lib/status-list/bitstring";
import { createStatusChecker, createStatusListPublisher } from "@/lib/status-list/publish";
import type { PresentationRequest, Slip, StatusRef } from "@/lib/types/slip";
import { memoryKV } from "@/lib/wallet/storage";
import { setupWallet, type OpenWallet } from "@/lib/wallet/vault";

const seed = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));
const NOW = new Date("2026-12-13T10:00:00Z");
const RAVI = { workerId: "ravi" };

let issuer: IssuerKeys;
let wallet: OpenWallet;
let other: OpenWallet;

beforeAll(async () => {
  process.env.ISSUER_ID = "did:web:issuer.qrypta.test";
  process.env.SESSION_SECRET = seed();
  process.env.ISSUER_ED25519_SK = seed();
  process.env.ISSUER_MLDSA65_SK = seed();
  issuer = loadIssuerKeys(process.env);
  wallet = await setupWallet(memoryKV(), "246810", { iterations: 1_000 });
  other = await setupWallet(memoryKV(), "135791", { iterations: 1_000 });
});

const issueDeps = (db: MemoryIssuerStore, extra: Partial<IssueDeps> = {}): IssueDeps => ({
  store: db,
  registry: db,
  issuer: () => ({ id: issuer.id, sk: issuer.sk }),
  workerClaims: (id) => getWorker(id)?.claims,
  workerIncome: getWorkerIncome,
  now: () => NOW,
  ...extra,
});

const refreshDeps = (db: MemoryIssuerStore, extra: Partial<RefreshDeps> = {}): RefreshDeps => ({
  store: db,
  registry: db,
  issuer: () => issuer,
  workerIncome: getWorkerIncome,
  now: () => NOW,
  ...extra,
});

async function issueIncome(db: MemoryIssuerStore, coversThrough?: string, w: OpenWallet = wallet, now = NOW): Promise<Slip> {
  const res = await handleIssue(
    JSON.stringify({ holder: w.holder.publicKeys, types: ["IncomeRecordFY"], ...(coversThrough ? { coversThrough } : {}) }),
    issueDeps(db, { now: () => now }),
    RAVI,
  );
  expect(res.status).toBe(200);
  return (res.body as { slips: Slip[] }).slips[0];
}

async function issueAge(db: MemoryIssuerStore, workerRef: string | undefined = "ravi"): Promise<Slip> {
  const [s] = await issueSlips(
    { holder: wallet.holder.publicKeys, workerRef, slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 3600 }] },
    { store: db, issuer: { id: issuer.id, sk: issuer.sk } },
  );
  return s;
}

const disclosureNamed = (slip: Slip, name: string) => slip.disclosures.find((d) => decodeDisclosure(d)[1] === name)!;
const facts = (slip: Slip) => Object.fromEntries(slip.disclosures.map((d) => decodeDisclosure(d)).map(([, n, v]) => [n, v]));
const refreshBody = (slip: Slip, coversThrough = disclosureNamed(slip, "coversThrough")) =>
  JSON.stringify({ slip: { body: slip.body, seal: slip.seal }, coversThrough });

const lender = getVerifier("quickcash-lending")!;
const lenderRequest = (required = lender.request): PresentationRequest => ({
  v: 1,
  sessionId: toB64u(crypto.getRandomValues(new Uint8Array(16))),
  nonce: toB64u(crypto.getRandomValues(new Uint8Array(32))),
  verifierId: lender.id,
  verifierName: lender.name,
  verifierCategory: lender.category,
  required,
  expiresAt: NOW.getTime() + 300_000,
});
const ctxFor = (req: PresentationRequest, isRevoked?: VerifyContext["isRevoked"]): VerifyContext => ({
  sessionId: req.sessionId,
  nonce: req.nonce,
  verifierId: req.verifierId,
  required: req.required,
  issuer: { issuer: issuer.id, alg: "Ed25519+ML-DSA-65", keys: issuer.publicKeys },
  now: NOW,
  isRevoked,
});
async function present(req: PresentationRequest, slip: Slip, names: string[]) {
  return buildPresentation(req, [{ slip, disclosures: pickDisclosures(slip, names) }], wallet.holder);
}
const base = incomeClaimNames(LENDER_FY).base;

// ---------------------------------------------------------------------------

describe("bit order end to end: revokeSlip (SQL mirror) -> publisher -> checker", () => {
  it("indexes 0, 7, 8, 15 and the last index flip exactly their own bit", async () => {
    for (const target of [0, 7, 8, 15, 63]) {
      const db = memoryIssuerStore({ bits: 64 });
      const slips: Slip[] = [];
      for (let i = 0; i < 64; i++) slips.push(await issueAge(db));
      const victim = slips.find((s) => s.body.status.index === target)!;
      expect(await db.revokeSlip(victim.id)).toBe("revoked");
      const pub = createStatusListPublisher(db, { ttlMs: 0 });
      const check = createStatusChecker((id) => pub.get(id));
      for (let i = 0; i < 64; i++) expect(await check({ list: "1", index: i }), `target ${target}, index ${i}`).toBe(i === target);
      await expect(check({ list: "1", index: 64 })).rejects.toThrow(RangeError);
    }
  }, 30_000); // 320 ML-DSA signatures: slow when the whole suite runs in parallel

  it("bytes match the W3C MSB-first layout (index 0 = 0x80, index 7 = 0x01)", async () => {
    const db = memoryIssuerStore({ bits: 16 });
    const s = [];
    for (let i = 0; i < 16; i++) s.push(await issueAge(db));
    await db.revokeSlip(s[0].id);
    await db.revokeSlip(s[7].id);
    await db.revokeSlip(s[9].id);
    expect([...(await db.readBits("1"))!]).toEqual([0x81, 0x40]);
  });
});

describe("status checker: hostile refs and payloads fail closed (throw)", () => {
  const good = async () => ({ encodedList: await compress(createList(64)) });
  it.each([
    ["negative index", { list: "1", index: -1 }],
    ["fractional index", { list: "1", index: 1.5 }],
    ["string index", { list: "1", index: "3" as unknown as number }],
    ["NaN index", { list: "1", index: NaN }],
    ["list id with slash", { list: "1/2", index: 0 }],
    ["empty list id", { list: "", index: 0 }],
    ["list id too long", { list: "a".repeat(65), index: 0 }],
    ["numeric list id", { list: 1 as unknown as string, index: 0 }],
  ])("%s", async (_n, ref) => {
    const check = createStatusChecker(good);
    await expect(check(ref as StatusRef)).rejects.toThrow();
  });

  it("null ref throws", async () => {
    await expect(createStatusChecker(good)(null as unknown as StatusRef)).rejects.toThrow();
  });

  it("garbage, non-gzip and empty payloads throw", async () => {
    for (const encodedList of ["!!!", "AAAA", "", toB64u(new Uint8Array([1, 2, 3]))]) {
      await expect(createStatusChecker(async () => ({ encodedList }))({ list: "1", index: 0 })).rejects.toThrow();
    }
  });

  it("a fetcher that rejects propagates as a throw", async () => {
    await expect(createStatusChecker(() => Promise.reject(new Error("net")))({ list: "1", index: 0 })).rejects.toThrow("net");
  });
});

describe("verifyPresentation: status hook failures never pass", () => {
  async function run(isRevoked: VerifyContext["isRevoked"]) {
    const slip = await issueIncome(memoryIssuerStore());
    const req = lenderRequest();
    return verifyPresentation(await present(req, slip, base), ctxFor(req, isRevoked));
  }
  it("throwing hook -> revoked, no claims", async () => {
    const out = await run(async () => { throw new Error("boom"); });
    expect(out.result).toBe("revoked");
    expect(out.claims).toEqual({});
  });
  it("hook returning anything but false -> revoked", async () => {
    expect((await run(async () => undefined as unknown as boolean)).result).toBe("revoked");
    expect((await run(async () => "false" as unknown as boolean)).result).toBe("revoked");
    expect((await run(async () => false)).result).toBe("valid");
  });
  it("timeout -> revoked", async () => {
    const out = await run(createStatusChecker(() => new Promise(() => {}), { timeoutMs: 20 }));
    expect(out.result).toBe("revoked");
  });
});

// ---------------------------------------------------------------------------

describe("GET /api/status-list/[listId] route: odd ids and failures", () => {
  async function getRoute(id: string) {
    const { GET } = await import("@/app/api/status-list/[listId]/route");
    return GET(new NextRequest(`http://localhost/api/status-list/${encodeURIComponent(id)}`), { params: Promise.resolve({ listId: id }) });
  }
  it("unknown or malformed ids are 404 with no-store and no list", async () => {
    const db = memoryIssuerStore();
    configureIssuerBackend({ store: db, registry: db, statusSource: db });
    for (const id of ["", "2", "a".repeat(65), "1 ", "1;drop table", "../1", "1%00", "__proto__x?", "é"]) {
      const res = await getRoute(id);
      expect(res.status, JSON.stringify(id)).toBe(404);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(await res.json()).not.toHaveProperty("encodedList");
    }
  });
  it("source failure -> 500 without leaking the error", async () => {
    configureIssuerBackend({
      store: memoryIssuerStore(),
      registry: memoryIssuerStore(),
      statusSource: { readBits: async () => { throw new Error("SUPABASE secret detail"); } },
    });
    const res = await getRoute("1");
    expect(res.status).toBe(500);
    expect(JSON.stringify(await res.json())).not.toMatch(/secret|SUPABASE/);
    expect(res.headers.get("cache-control")).toBe("no-store");
  });
});

describe("POST /api/revoke route: front half", () => {
  async function post(body: string, opts: { cookie?: boolean; type?: string } = {}) {
    const db = memoryIssuerStore();
    configureIssuerBackend({ store: db, registry: db, statusSource: db });
    const { POST } = await import("@/app/api/revoke/route");
    const { createSessionToken } = await import("@/lib/bank/session");
    const { sessionSecret } = await import("@/lib/bank/session-server");
    const headers: Record<string, string> = { "content-type": opts.type ?? "application/json" };
    if (opts.cookie !== false) headers.cookie = `qrypta_bank=${createSessionToken("ravi", sessionSecret()).token}`;
    return POST(new NextRequest("http://localhost/api/revoke", { method: "POST", headers, body }));
  }
  it("401 without a session, 415 for form posts, 413 for big bodies, 400 for junk", async () => {
    const id = "A".repeat(43);
    expect((await post(JSON.stringify({ slipId: id }), { cookie: false })).status).toBe(401);
    expect((await post(`slipId=${id}`, { type: "application/x-www-form-urlencoded" })).status).toBe(415);
    expect((await post(JSON.stringify({ slipId: id }), { type: "text/plain" })).status).toBe(415);
    expect((await post(JSON.stringify({ slipId: id, pad: "x".repeat(5000) }))).status).toBe(413);
    expect((await post("{\"slipId\":")).status).toBe(400);
    expect((await post(JSON.stringify({ slipId: id }))).status).toBe(404);
  });
});

describe("revoke handler: more hostile inputs", () => {
  it("rejects ids with bad characters / wrong length / prototype keys", async () => {
    const db = memoryIssuerStore();
    const mine = await issueAge(db);
    for (const raw of [
      JSON.stringify({ slipId: mine.id + "=" }),
      JSON.stringify({ slipId: mine.id.slice(0, 42) + "+" }),
      JSON.stringify({ slipId: " " + mine.id.slice(1) }),
      JSON.stringify({ slipId: [mine.id] }),
      '{"__proto__":{"slipId":"x"}}',
      JSON.stringify({ slipid: mine.id }),
    ]) {
      expect((await handleRevoke(raw, { registry: db }, RAVI)).status, raw.slice(0, 60)).toBe(400);
    }
    expect(db.rows.get(mine.id)!.revoked_at).toBeNull();
  });

  it("another worker cannot revoke, and gets the same response as for a missing id", async () => {
    const db = memoryIssuerStore();
    const mine = await issueAge(db);
    const a = await handleRevoke(JSON.stringify({ slipId: mine.id }), { registry: db }, { workerId: "mallory" });
    const b = await handleRevoke(JSON.stringify({ slipId: "B".repeat(43) }), { registry: db }, { workerId: "mallory" });
    expect(a).toEqual(b);
    expect(a.status).toBe(404);
    expect(bitIsRevoked((await db.readBits("1"))!, mine.body.status.index)).toBe(false);
  });

  it("a slip with no worker_ref (pre-phase-5 row) cannot be revoked by anyone via the API", async () => {
    const db = memoryIssuerStore();
    const legacy = await issueAge(db);
    (db.rows.get(legacy.id) as { worker_ref: string | null }).worker_ref = null; // as rows issued before migration 002
    expect((await handleRevoke(JSON.stringify({ slipId: legacy.id }), { registry: db }, RAVI)).status).toBe(404);
  });

  it("revoking twice keeps exactly one bit set and does not touch neighbours", async () => {
    const db = memoryIssuerStore();
    const a = await issueAge(db);
    const b = await issueAge(db);
    await handleRevoke(JSON.stringify({ slipId: a.id }), { registry: db }, RAVI);
    await handleRevoke(JSON.stringify({ slipId: a.id }), { registry: db }, RAVI);
    const bits = (await db.readBits("1"))!;
    expect(bitIsRevoked(bits, a.body.status.index)).toBe(true);
    expect(bitIsRevoked(bits, b.body.status.index)).toBe(false);
  });
});

// ---------------------------------------------------------------------------

describe("issue with the income slip: request validation", () => {
  it("coversThrough without IncomeRecordFY is 400 and writes nothing", async () => {
    const db = memoryIssuerStore();
    const res = await handleIssue(JSON.stringify({ holder: wallet.holder.publicKeys, types: ["AgeOver18"], coversThrough: "2026-10" }), issueDeps(db), RAVI);
    expect(res.status).toBe(400);
    expect(db.rows.size).toBe(0);
  });
  it.each(["2026-13", "2026-1", "2026-00", "26-10", "2026/10", "2026-10-01", " 2026-10", 202610, null, ["2026-10"]])("malformed coversThrough %j -> 400", async (ct) => {
    const db = memoryIssuerStore();
    const res = await handleIssue(JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY"], coversThrough: ct }), issueDeps(db), RAVI);
    expect(res.status).toBe(400);
    expect(db.rows.size).toBe(0);
  });
  it("IncomeRecordFY twice in types is 400", async () => {
    const res = await handleIssue(JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY", "IncomeRecordFY"] }), issueDeps(memoryIssuerStore()), RAVI);
    expect(res.status).toBe(400);
  });
  it("income + KYC types in one request: all issued, only income claims in the income slip", async () => {
    const db = memoryIssuerStore();
    const res = await handleIssue(
      JSON.stringify({ holder: wallet.holder.publicKeys, types: ["AgeOver18", "IncomeRecordFY", "DrivingLicenceValid"], coversThrough: "2026-10" }),
      issueDeps(db),
      RAVI,
    );
    expect(res.status).toBe(200);
    const slips = (res.body as { slips: Slip[] }).slips;
    expect(slips.map((s) => s.body.type)).toEqual(["AgeOver18", "IncomeRecordFY", "DrivingLicenceValid"]);
    expect(facts(slips[1]).coversThrough).toBe("2026-10");
    expect(facts(slips[0])).toEqual({ ageOver18: true });
    for (const s of slips) expect(db.rows.get(s.id)!.worker_ref).toBe("ravi");
  });
  it("a slip of another worker's income is never superseded by ravi's issuance", async () => {
    const db = memoryIssuerStore();
    // someone else's income slip (inserted directly, as another worker)
    const [theirs] = await issueSlips(
      { holder: other.holder.publicKeys, workerRef: "asha", slips: [{ type: "IncomeRecordFY", claims: { fy: "2026-27" }, ttlSeconds: 3600 }] },
      { store: db, issuer: { id: issuer.id, sk: issuer.sk } },
    );
    await issueIncome(db);
    expect(db.rows.get(theirs.id)).toMatchObject({ revoked_at: null, superseded_by: null });
  });
});

describe("no claim values or amounts in issuer DB rows", () => {
  it("rows hold ids, keys, status and dates only", async () => {
    const db = memoryIssuerStore();
    const inc = await issueIncome(db, "2026-10");
    const ref = await handleIncomeRefresh(refreshBody(inc), refreshDeps(db), RAVI);
    expect(ref.status).toBe(200);
    const dump = JSON.stringify([...db.rows.values()]);
    for (const needle of ["22340", "31250", "27450", "20k-25k", "25k-35k", "1.5L", "XXXX4821", "2026-27", "coversThrough", "month_", "monthsWithIncome", "SWIFTDROP", "ageOver18"]) {
      expect(dump, needle).not.toContain(needle);
    }
    // covers_through (review fix 4): a month label only, e.g. "2026-11"; no amount or band.
    const allowed = new Set(["id", "type", "worker_ref", "holder_ed25519", "holder_mldsa65", "status_list", "status_index", "alg", "issued_at", "expires_at", "superseded_by", "revoked_at", "covers_through"]);
    for (const r of db.rows.values()) if (r.covers_through !== null) expect(r.covers_through).toMatch(/^\d{4}-\d{2}$/);
    for (const r of db.rows.values()) for (const k of Object.keys(r)) expect(allowed.has(k), k).toBe(true);
  });
});

// ---------------------------------------------------------------------------

describe("income math: band edges and exclusions", () => {
  it.each([
    [0, "0k-5k"],
    [4_999, "0k-5k"],
    [5_000, "5k-10k"],
    [24_999, "20k-25k"],
    [25_000, "25k-35k"],
    [34_999, "25k-35k"],
    [35_000, "35k-50k"],
    [49_999, "35k-50k"],
    [50_000, "50k+"],
    [10_000_000, "50k+"],
  ])("incomeBand(%i) = %s", (amt, band) => expect(incomeBand(amt)).toBe(band));

  it.each([
    [0, "0-50k"],
    [99_999, "50k-1L"],
    [100_000, "1L-1.5L"],
    [450_000, "4.5L-5L"],
    [499_999, "4.5L-5L"],
    [500_000, "5L+"],
  ])("fyToDateBand(%i) = %s", (t, b) => expect(fyToDateBand(t)).toBe(b));

  it("each excluded kind alone yields zero; counted kinds sum; outside-FY and future credits ignored", () => {
    const c = (date: string, amount: number, kind: Credit["kind"]): Credit => ({ date, amount, kind, narration: "x" });
    for (const kind of ["self_transfer", "loan", "refund", "cash"] as const) {
      expect(monthlyIncome([c("2026-05-10", 9_999, kind)], "2026-05").every((m) => m.amount === 0), kind).toBe(true);
    }
    const months = monthlyIncome(
      [
        c("2026-05-01", 1_000, "platform_payout"),
        c("2026-05-31", 2_000, "salary"),
        c("2026-05-15", 3_000, "client_payment"),
        c("2026-03-31", 50_000, "salary"), // previous FY
        c("2026-06-01", 70_000, "salary"), // after coversThrough
        c("2027-05-01", 70_000, "salary"), // next FY, same month number
      ],
      "2026-05",
    );
    expect(months).toEqual([{ month: "2026-04", amount: 0 }, { month: "2026-05", amount: 6_000 }]);
    const claims = buildIncomeClaims({ fy: "2026-27", coversThrough: "2026-05", account: "XXXX1234", months });
    expect(claims).toMatchObject({ "month_2026-04_band": "0k-5k", "month_2026-04_amount": 0, "month_2026-05_band": "5k-10k", monthsWithIncome: 1, fyToDate_band: "0-50k" });
  });

  it("buildIncomeClaims rejects fractional or unmasked inputs", () => {
    const months = [{ month: "2026-04", amount: 4_999.5 }];
    expect(() => buildIncomeClaims({ fy: "2026-27", coversThrough: "2026-04", account: "XXXX1234", months })).toThrow();
    expect(() => buildIncomeClaims({ fy: "2026-27", coversThrough: "2026-04", account: "123456781234", months: [{ month: "2026-04", amount: 1 }] })).toThrow();
    expect(() => buildIncomeClaims({ fy: "2026-27", coversThrough: "2026-04", account: "XXXX1234", months: [{ month: "2026-04", amount: Number.MAX_SAFE_INTEGER + 2 }] })).toThrow();
  });
});

// ---------------------------------------------------------------------------

describe("income refresh: adversarial", () => {
  it("past the last completed month -> 409, store untouched", async () => {
    const db = memoryIssuerStore();
    const nov = await issueIncome(db, "2026-11");
    const n = db.rows.size;
    expect((await handleIncomeRefresh(refreshBody(nov), refreshDeps(db), RAVI)).status).toBe(409);
    expect(db.rows.size).toBe(n);
    expect(db.rows.get(nov.id)!.revoked_at).toBeNull();
  });

  it("refreshing a revoked (not superseded) slip -> 409", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    await handleRevoke(JSON.stringify({ slipId: oct.id }), { registry: db }, RAVI);
    const res = await handleIncomeRefresh(refreshBody(oct), refreshDeps(db), RAVI);
    expect(res).toMatchObject({ status: 409, body: { error: expect.stringMatching(/revoked/) } });
  });

  it("coversThrough disclosure taken from a different income slip is refused", async () => {
    const db = memoryIssuerStore();
    const a = await issueIncome(db, "2026-09", wallet);
    const b = await issueIncome(db, "2026-10", other);
    const res = await handleIncomeRefresh(refreshBody(a, disclosureNamed(b, "coversThrough")), refreshDeps(db), RAVI);
    expect(res.status).toBe(400);
  });

  it("tampered coversThrough disclosure (same salt, other month) is refused", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    const [salt] = decodeDisclosure(disclosureNamed(oct, "coversThrough"));
    const forged = toB64u(utf8(JSON.stringify([salt, "coversThrough", "2026-05"])));
    expect((await handleIncomeRefresh(refreshBody(oct, forged), refreshDeps(db), RAVI)).status).toBe(400);
    expect((await handleIncomeRefresh(refreshBody(oct, makeDisclosure("coversThrough", "2026-10").encoded), refreshDeps(db), RAVI)).status).toBe(400);
  });

  it("forged seal: our ed25519 half + someone's ML-DSA half, or swapped halves -> 400", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    const forged = hybridSign(utf8(canonicalize(oct.body)), { ed25519: issuer.sk.ed25519, mldsa65: seedlessMldsa() });
    const mixed = { ed25519: oct.seal.ed25519, mldsa65: forged.mldsa65 };
    expect((await handleIncomeRefresh(JSON.stringify({ slip: { body: oct.body, seal: mixed }, coversThrough: disclosureNamed(oct, "coversThrough") }), refreshDeps(db), RAVI)).status).toBe(400);
    const swapped = { ed25519: oct.seal.mldsa65, mldsa65: oct.seal.ed25519 };
    expect((await handleIncomeRefresh(JSON.stringify({ slip: { body: oct.body, seal: swapped }, coversThrough: disclosureNamed(oct, "coversThrough") }), refreshDeps(db), RAVI)).status).toBe(400);
    expect(db.rows.get(oct.id)!.revoked_at).toBeNull();
  });

  it("valid seal but slip unknown to the registry (e.g. deleted row) -> 404, no new slip", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    db.rows.delete(oct.id);
    const n = db.rows.size;
    expect((await handleIncomeRefresh(refreshBody(oct), refreshDeps(db), RAVI)).status).toBe(404);
    expect(db.rows.size).toBe(n);
  });

  it("oversized body 413, long coversThrough 400, wrong JSON shapes 400", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    expect((await handleIncomeRefresh("x".repeat(33 * 1024), refreshDeps(db), RAVI)).status).toBe(413);
    expect((await handleIncomeRefresh(refreshBody(oct, "A".repeat(600)), refreshDeps(db), RAVI)).status).toBe(400);
    for (const raw of ["[]", "null", "1", JSON.stringify({ slip: [], coversThrough: "x" }), JSON.stringify({ slip: { body: oct.body, seal: oct.seal, extra: 1 }, coversThrough: "x" }), JSON.stringify({ slip: { body: oct.body, seal: oct.seal } })]) {
      expect((await handleIncomeRefresh(raw, refreshDeps(db), RAVI)).status, raw.slice(0, 40)).toBe(400);
    }
  });

  it("refresh into the next month at an FY boundary: 2027-02 -> 2027-03 ok in April; 2027-03 -> new FY refused", async () => {
    const db = memoryIssuerStore();
    const april = new Date("2027-04-05T10:00:00Z");
    const feb = await issueIncome(db, "2027-02", wallet, april);
    expect(facts(feb).fy).toBe("2026-27");
    const r = await handleIncomeRefresh(refreshBody(feb), refreshDeps(db, { now: () => april }), RAVI);
    expect(r.status).toBe(200);
    const mar = (r.body as { slip: Slip }).slip;
    expect(facts(mar)).toMatchObject({ coversThrough: "2027-03", fy: "2026-27" });
    expect((await handleIncomeRefresh(refreshBody(mar), refreshDeps(db, { now: () => new Date("2027-05-05T10:00:00Z") }), RAVI)).status).toBe(409);
  });

  it("issuing coversThrough in the previous FY is refused once the new FY's first month has completed", async () => {
    const res = await handleIssue(
      JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY"], coversThrough: "2027-03" }),
      issueDeps(memoryIssuerStore(), { now: () => new Date("2027-05-05T10:00:00Z") }),
      RAVI,
    );
    expect(res.status).toBe(400);
  });

  it("two concurrent refreshes of the same slip: exactly one wins, one live successor", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    const [a, b] = await Promise.all([
      handleIncomeRefresh(refreshBody(oct), refreshDeps(db), RAVI),
      handleIncomeRefresh(refreshBody(oct), refreshDeps(db), RAVI),
    ]);
    expect([a.status, b.status].sort()).toEqual([200, 409]);
    const live = [...db.rows.values()].filter((r) => r.type === "IncomeRecordFY" && r.revoked_at === null);
    expect(live).toHaveLength(1);
    expect(db.rows.get(oct.id)!.superseded_by).toBe(live[0].id);
  });

  it("another worker's bank session cannot refresh ravi's slip", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    expect((await handleIncomeRefresh(refreshBody(oct), refreshDeps(db), { workerId: "mallory" })).status).toBe(404);
    expect(db.rows.get(oct.id)!.revoked_at).toBeNull();
  });
});

function seedlessMldsa(): Uint8Array {
  // a different ML-DSA-65 secret key, via the same seed derivation the app uses
  return loadIssuerKeys({ ...process.env, ISSUER_ED25519_SK: seed(), ISSUER_MLDSA65_SK: seed() }).sk.mldsa65;
}

// ---------------------------------------------------------------------------

describe("verifier: optional facts and amounts", () => {
  it("exact amount shared when the session's optional list has bands only -> bad_disclosure", async () => {
    const slip = await issueIncome(memoryIssuerStore());
    const names = incomeClaimNames(LENDER_FY);
    const req = lenderRequest([{ type: "IncomeRecordFY", claims: names.base, optional: names.bands }]);
    const out = await verifyPresentation(await present(req, slip, [...base, "month_2026-04_amount"]), ctxFor(req));
    expect(out.result).toBe("bad_disclosure");
    expect(out.claims).toEqual({});
  });

  it("a session without optional refuses every extra fact", async () => {
    const slip = await issueIncome(memoryIssuerStore());
    const req = lenderRequest([{ type: "IncomeRecordFY", claims: base }]);
    expect((await verifyPresentation(await present(req, slip, [...base, "month_2026-04_band"]), ctxFor(req))).result).toBe("bad_disclosure");
    expect((await verifyPresentation(await present(req, slip, base), ctxFor(req))).result).toBe("valid");
  });

  it("bands-only presentation never carries an amount in the verdict", async () => {
    const slip = await issueIncome(memoryIssuerStore());
    const req = lenderRequest();
    const bands = incomeClaimNames(LENDER_FY).bands.filter((b) => b <= "month_2026-11_band");
    const out = await verifyPresentation(await present(req, slip, [...base, ...bands]), ctxFor(req));
    expect(out.result).toBe("valid");
    const s = JSON.stringify(out);
    expect(s).not.toMatch(/_amount/);
    expect(s).not.toContain("27450");
  });

  it("each required base fact missing alone -> bad_disclosure", async () => {
    const slip = await issueIncome(memoryIssuerStore());
    for (const drop of base) {
      const req = lenderRequest();
      const out = await verifyPresentation(await present(req, slip, base.filter((b) => b !== drop)), ctxFor(req));
      expect(out.result, drop).toBe("bad_disclosure");
    }
  });

  it("holder proof does not cover a swapped disclosure (band replaced by amount after signing)", async () => {
    const slip = await issueIncome(memoryIssuerStore());
    const req = lenderRequest();
    const p = await present(req, slip, [...base, "month_2026-11_band"]);
    p.slips[0].disclosures[p.slips[0].disclosures.length - 1] = disclosureNamed(slip, "month_2026-11_amount");
    expect((await verifyPresentation(p, ctxFor(req))).result).toBe("bad_holder_proof");
    // and a dropped one
    const p2 = await present(req, slip, [...base, "month_2026-11_band"]);
    p2.slips[0].disclosures.pop();
    expect((await verifyPresentation(p2, ctxFor(req))).result).toBe("bad_holder_proof");
  });

  it("a forged disclosure (fresh salt) for a requested optional name is refused", async () => {
    const slip = await issueIncome(memoryIssuerStore());
    const req = lenderRequest();
    const p = await present(req, slip, base);
    p.slips[0].disclosures.push(makeDisclosure("month_2026-11_band", "50k+").encoded);
    expect((await verifyPresentation(p, ctxFor(req))).result).toBe("bad_disclosure");
  });

  it("superseded income slip (via re-issue, not refresh) fails as revoked; the newer one passes", async () => {
    const db = memoryIssuerStore();
    const old = await issueIncome(db, "2026-10");
    const fresh = await issueIncome(db, "2026-11");
    const pub = createStatusListPublisher(db, { ttlMs: 0 });
    const isRevoked = createStatusChecker((id) => pub.get(id));
    const r1 = lenderRequest();
    expect((await verifyPresentation(await present(r1, old, base), ctxFor(r1, isRevoked))).result).toBe("revoked");
    const r2 = lenderRequest();
    expect((await verifyPresentation(await present(r2, fresh, base), ctxFor(r2, isRevoked))).result).toBe("valid");
  });

  it("wallet matchRequest offers months only up to coversThrough", async () => {
    const slip = await issueIncome(memoryIssuerStore(), "2026-08");
    const [m] = matchRequest(lender.request, [slip], wallet.holder.publicKeys, NOW);
    const names = m.optionalFacts.map((f) => f.name);
    expect(names).toContain("month_2026-08_amount");
    expect(names.some((n) => n >= "month_2026-09")).toBe(false);
    expect(m.missing).toEqual([]);
  });
});
