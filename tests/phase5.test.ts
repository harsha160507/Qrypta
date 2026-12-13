import { describe, it, expect, beforeAll, vi } from "vitest";
import { NextRequest } from "next/server";
import { canonicalize } from "@/lib/crypto/canonical";
import { toB64u, utf8 } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridSign } from "@/lib/crypto/hybrid";
import { getWorkerIncome } from "@/lib/issuer/mock-transactions";
import { getWorker } from "@/lib/issuer/mock-workers";
import { loadIssuerKeys, type IssuerKeys } from "@/lib/issuer/keys";
import { buildPresentation, matchRequest, pickDisclosures } from "@/lib/presentation/build";
import { parseRequired } from "@/lib/presentation/request";
import { handleCreateSession, handlePresent } from "@/lib/presentation/session-handler";
import { createSessionStore } from "@/lib/presentation/session-store";
import { getVerifier, LENDER_FY } from "@/lib/presentation/verifiers";
import { verifyPresentation, type VerifyContext } from "@/lib/presentation/verify";
import { decodeDisclosure, makeDisclosure } from "@/lib/sd/disclosure";
import { slipIdFromBody } from "@/lib/slips/id";
import {
  buildIncomeClaims,
  coversThroughError,
  endOfNextMonth,
  fyMonths,
  fyToDateBand,
  incomeClaimNames,
  lastCompletedMonth,
  monthlyIncome,
  needsSecondApproval,
} from "@/lib/slips/income";
import { handleIncomeRefresh, type RefreshDeps } from "@/lib/slips/income-refresh";
import { issueSlips } from "@/lib/slips/issue";
import { handleIssue, type IssueDeps } from "@/lib/slips/issue-handler";
import { memoryIssuerStore, pgSetBit, type MemoryIssuerStore } from "@/lib/slips/registry";
import { handleListSlips, handleRevoke } from "@/lib/slips/revoke-handler";
import { configureIssuerBackend } from "@/lib/slips/server";
import { parseByteaHex } from "@/lib/slips/store";
import { createList, decompress, isRevoked as bitIsRevoked, setRevoked } from "@/lib/status-list/bitstring";
import { createStatusChecker, createStatusListPublisher, pgBitPosition } from "@/lib/status-list/publish";
import type { Presentation, PresentationRequest, Slip } from "@/lib/types/slip";
import { memoryKV } from "@/lib/wallet/storage";
import { setupWallet, type OpenWallet } from "@/lib/wallet/vault";

const seed = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));
const NOW = new Date("2026-12-13T10:00:00Z"); // demo date: last completed month = 2026-11
const RAVI = { workerId: "ravi" };

let issuer: IssuerKeys;
let wallet: OpenWallet;

beforeAll(async () => {
  process.env.ISSUER_ID = "did:web:issuer.qrypta.test";
  process.env.SESSION_SECRET = seed();
  process.env.ISSUER_ED25519_SK = seed();
  process.env.ISSUER_MLDSA65_SK = seed();
  issuer = loadIssuerKeys(process.env);
  wallet = await setupWallet(memoryKV(), "246810", { iterations: 1_000 });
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

async function issueIncome(db: MemoryIssuerStore, coversThrough?: string, now = NOW): Promise<Slip> {
  const res = await handleIssue(
    JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY"], ...(coversThrough ? { coversThrough } : {}) }),
    issueDeps(db, { now: () => now }),
    RAVI,
  );
  expect(res.status).toBe(200);
  return (res.body as { slips: Slip[] }).slips[0];
}

const facts = (slip: Slip) => Object.fromEntries(slip.disclosures.map((d) => decodeDisclosure(d)).map(([, n, v]) => [n, v]));
const disclosureNamed = (slip: Slip, name: string) => slip.disclosures.find((d) => decodeDisclosure(d)[1] === name)!;

// ---------------------------------------------------------------------------

describe("status list bit order: Postgres set_bit (LSB-first) vs the W3C list (MSB-first)", () => {
  it("set_bit at pgBitPosition(i) sets exactly status index i", () => {
    const indexes = [0, 1, 6, 7, 8, 9, 15, 16, 97, 98, 1023, 131_071];
    for (const i of indexes) {
      const viaSql = createList();
      pgSetBit(viaSql, pgBitPosition(i));
      const direct = createList();
      setRevoked(direct, i);
      expect(viaSql).toEqual(direct);
      expect(bitIsRevoked(viaSql, i)).toBe(true);
      if (i > 0) expect(bitIsRevoked(viaSql, i - 1)).toBe(false);
      if (i < 131_071) expect(bitIsRevoked(viaSql, i + 1)).toBe(false);
    }
  });

  it("the naive set_bit(bits, i) would flip the wrong bit (why the formula exists)", () => {
    const naive = createList(64);
    pgSetBit(naive, 1);
    expect(bitIsRevoked(naive, 1)).toBe(false);
    expect(bitIsRevoked(naive, 6)).toBe(true);
  });

  it("matches the SQL formula (i / 8) * 8 + (7 - i % 8)", () => {
    for (let i = 0; i < 200; i++) expect(pgBitPosition(i)).toBe(Math.floor(i / 8) * 8 + (7 - (i % 8)));
    expect(() => pgBitPosition(-1)).toThrow(RangeError);
  });

  it("parses PostgREST bytea hex", () => {
    expect(parseByteaHex("\\x00ff10")).toEqual(new Uint8Array([0, 255, 16]));
    expect(() => parseByteaHex("00ff")).toThrow();
    expect(() => parseByteaHex("\\x0")).toThrow();
    expect(() => parseByteaHex(null)).toThrow();
  });
});

describe("GET /api/status-list/[listId]", () => {
  it("serves the whole list gzip+base64url with a short cache, and shows a revoke at once", async () => {
    const db = memoryIssuerStore();
    configureIssuerBackend({ store: db, registry: db, statusSource: db });
    const [slip] = await issueSlips(
      { holder: wallet.holder.publicKeys, workerRef: "ravi", slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 3600 }] },
      { store: db, issuer: { id: issuer.id, sk: issuer.sk } },
    );
    const { GET } = await import("@/app/api/status-list/[listId]/route");
    const get = async (id: string) => GET(new NextRequest(`http://localhost/api/status-list/${id}`), { params: Promise.resolve({ listId: id }) });

    const res = await get("1");
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("public, max-age=5");
    const body = await res.json();
    expect(body).toMatchObject({ listId: "1", size: 131_072, encoding: "gzip+base64url", bitOrder: "msb-first", issuer: issuer.id });
    const list = await decompress(body.encodedList);
    expect(list.length).toBe(16_384);
    expect(bitIsRevoked(list, slip.body.status.index)).toBe(false);

    // Revoke through the route, then the very next download has the bit set (cache dropped).
    const { POST } = await import("@/app/api/revoke/route");
    const { createSessionToken } = await import("@/lib/bank/session");
    const { sessionSecret } = await import("@/lib/bank/session-server");

    const { token } = createSessionToken("ravi", sessionSecret());
    const rv = await POST(
      new NextRequest("http://localhost/api/revoke", {
        method: "POST",
        headers: { "content-type": "application/json", cookie: `qrypta_bank=${token}` },
        body: JSON.stringify({ slipId: slip.id }),
      }),
    );
    expect(rv.status).toBe(200);
    const after = await decompress((await (await get("1")).json()).encodedList);
    expect(bitIsRevoked(after, slip.body.status.index)).toBe(true);

    expect((await get("2")).status).toBe(404);
    expect((await get("..%2F1")).status).toBe(404);
  });
});

describe("status checker (verifier's isRevoked hook)", () => {
  it("reads the published list and the right bit", async () => {
    const db = memoryIssuerStore();
    await db.allocateStatusIndexes(10);
    pgSetBit(db.lists.get("1")!.bits, pgBitPosition(3));
    const pub = createStatusListPublisher(db);
    const check = createStatusChecker((id) => pub.get(id));
    expect(await check({ list: "1", index: 3 })).toBe(true);
    expect(await check({ list: "1", index: 4 })).toBe(false);
    await expect(check({ list: "9", index: 3 })).rejects.toThrow(/not found/);
    await expect(check({ list: "1", index: 131_072 })).rejects.toThrow(RangeError);
    await expect(check({ list: "../x", index: 1 })).rejects.toThrow();
  });

  it("times out instead of hanging, and verification then fails closed as revoked", async () => {
    const never = createStatusChecker(() => new Promise(() => {}), { timeoutMs: 30 });
    await expect(never({ list: "1", index: 0 })).rejects.toThrow(/timed out/);
  });

  it("publisher caches briefly, does not cache failures, and invalidate drops the copy", async () => {
    let t = 0;
    let calls = 0;
    let fail = true;
    const pub = createStatusListPublisher(
      {
        readBits: async () => {
          calls++;
          if (fail) throw new Error("db down");
          return createList(64);
        },
      },
      { ttlMs: 1000, now: () => t },
    );
    await expect(pub.get("1")).rejects.toThrow();
    fail = false;
    await pub.get("1");
    await pub.get("1");
    expect(calls).toBe(2);
    pub.invalidate("1");
    await pub.get("1");
    t = 5000;
    await pub.get("1");
    expect(calls).toBe(4);
  });
});

// ---------------------------------------------------------------------------

async function presentTo(req: PresentationRequest, slips: Slip[], pick: (m: ReturnType<typeof matchRequest>[number]) => string[], chosen = {}) {
  const matches = matchRequest(req.required, slips, wallet.holder.publicKeys, NOW, chosen);
  return buildPresentation(req, matches.map((m) => ({ slip: m.slip!, disclosures: pickDisclosures(m.slip!, pick(m)) })), wallet.holder);
}

function ctxFor(req: PresentationRequest, isRevoked?: VerifyContext["isRevoked"]): VerifyContext {
  return {
    sessionId: req.sessionId,
    nonce: req.nonce,
    verifierId: req.verifierId,
    required: req.required,
    issuer: { issuer: issuer.id, alg: "Ed25519+ML-DSA-65", keys: issuer.publicKeys },
    now: NOW,
    isRevoked,
  };
}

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

describe("verifyPresentation with the status hook", () => {
  it("a revoked slip fails with result revoked; a live one passes the status row", async () => {
    const db = memoryIssuerStore();
    const slip = await issueIncome(db);
    const pub = createStatusListPublisher(db, { ttlMs: 0 });
    const isRevoked = createStatusChecker((id) => pub.get(id));
    const req = lenderRequest();
    const bandsOnly = (m: ReturnType<typeof matchRequest>[number]) => [...m.requested.claims, ...m.optionalFacts.filter((f) => !needsSecondApproval(f.name)).map((f) => f.name)];

    const ok = await verifyPresentation(await presentTo(req, [slip], bandsOnly), ctxFor(req, isRevoked));
    expect(ok.result).toBe("valid");
    expect(ok.checks.find((c) => c.id === "status")!.ok).toBe(true);

    await db.revokeSlip(slip.id);
    const req2 = lenderRequest();
    const bad = await verifyPresentation(await presentTo(req2, [slip], bandsOnly), ctxFor(req2, isRevoked));
    expect(bad.result).toBe("revoked");
    expect(bad.checks.find((c) => c.id === "status")!.ok).toBe(false);
    expect(bad.claims).toEqual({});
  });

  it("a status check that times out fails closed", async () => {
    const db = memoryIssuerStore();
    const slip = await issueIncome(db);
    const req = lenderRequest();
    const out = await verifyPresentation(
      await presentTo(req, [slip], (m) => m.requested.claims),
      ctxFor(req, createStatusChecker(() => new Promise(() => {}), { timeoutMs: 30 })),
    );
    expect(out.result).toBe("revoked");
    expect(out.detail).toMatch(/could not be checked/);
  });
});

// ---------------------------------------------------------------------------

describe("income claims", () => {
  const ravi = getWorkerIncome("ravi")!;

  it("applies the income rule: self-transfers, loans, refunds and cash do not count", () => {
    const months = monthlyIncome(ravi.credits, "2026-11");
    expect(months).toEqual([
      { month: "2026-04", amount: 22_340 },
      { month: "2026-05", amount: 18_910 },
      { month: "2026-06", amount: 3_200 },
      { month: "2026-07", amount: 0 },
      { month: "2026-08", amount: 21_500 },
      { month: "2026-09", amount: 26_800 },
      { month: "2026-10", amount: 31_250 },
      { month: "2026-11", amount: 27_450 },
    ]);
    // The excluded kinds really are in the data.
    const kinds = new Set(ravi.credits.map((c) => c.kind));
    for (const k of ["self_transfer", "loan", "refund", "cash"] as const) expect(kinds.has(k)).toBe(true);
    expect(monthlyIncome(ravi.credits, "2026-10")).toHaveLength(7);
  });

  it("band and exact amount are separate claims per month, plus FY totals", () => {
    const c = buildIncomeClaims({ fy: "2026-27", coversThrough: "2026-11", account: "XXXX4821", months: monthlyIncome(ravi.credits, "2026-11") });
    expect(c).toMatchObject({
      fy: "2026-27",
      coversThrough: "2026-11",
      account: "XXXX4821",
      "month_2026-04_band": "20k-25k",
      "month_2026-04_amount": 22_340,
      "month_2026-06_band": "0k-5k",
      "month_2026-07_band": "0k-5k",
      "month_2026-07_amount": 0,
      "month_2026-11_band": "25k-35k",
      "month_2026-11_amount": 27_450,
      fyToDate_band: "1.5L-2L",
      monthsWithIncome: 7,
    });
    expect(Object.keys(c)).toHaveLength(3 + 8 * 2 + 2);
    expect(c).not.toHaveProperty("month_2026-12_band");
  });

  it("every claim of an issued income slip is its own disclosure", async () => {
    const slip = await issueIncome(memoryIssuerStore());
    const names = slip.disclosures.map((d) => decodeDisclosure(d)[1]);
    expect(names).toContain("month_2026-05_band");
    expect(names).toContain("month_2026-05_amount");
    expect(new Set(names).size).toBe(names.length);
    expect(slip.body._sd).toHaveLength(names.length);
  });

  it("rejects malformed input", () => {
    const months = monthlyIncome(ravi.credits, "2026-05");
    expect(() => buildIncomeClaims({ fy: "2026-27", coversThrough: "2026-05", account: "4821", months })).toThrow(/masked/);
    expect(() => buildIncomeClaims({ fy: "2026-27", coversThrough: "2026-06", account: "XXXX4821", months })).toThrow(/months/);
    expect(() => buildIncomeClaims({ fy: "2025-26", coversThrough: "2026-05", account: "XXXX4821", months })).toThrow();
    expect(() => buildIncomeClaims({ fy: "2026-27", coversThrough: "2026-05", account: "XXXX4821", months: [months[0], { month: "2026-05", amount: -1 }] })).toThrow();
  });

  it("FY-to-date bands and month helpers", () => {
    expect(fyToDateBand(0)).toBe("0-50k");
    expect(fyToDateBand(49_999)).toBe("0-50k");
    expect(fyToDateBand(50_000)).toBe("50k-1L");
    expect(fyToDateBand(151_450)).toBe("1.5L-2L");
    expect(fyToDateBand(600_000)).toBe("5L+");
    expect(fyMonths("2026-27")[0]).toBe("2026-04");
    expect(fyMonths("2026-27")[11]).toBe("2027-03");
    expect(() => fyMonths("2026-28")).toThrow();
    // Month boundaries are read in IST (UTC+5:30).
    expect(lastCompletedMonth(new Date("2026-11-30T18:29:00Z"))).toBe("2026-10");
    expect(lastCompletedMonth(new Date("2026-11-30T18:31:00Z"))).toBe("2026-11");
    // exp: end of next month (31 Jan 2027, 23:59:59 IST).
    expect(new Date(endOfNextMonth(NOW) * 1000).toISOString()).toBe("2027-01-31T18:29:59.000Z");
    expect(coversThroughError("2026-11", NOW)).toBeNull();
    expect(coversThroughError("2026-10", NOW)).toBeNull();
    expect(coversThroughError("2026-12", NOW)).toMatch(/last completed month/);
    expect(coversThroughError("2026-03", NOW)).toMatch(/FY 2026-27/);
  });
});

describe("POST /api/issue with the income slip", () => {
  it("defaults to the last completed month, takes an earlier demo month, never a later one", async () => {
    expect(facts(await issueIncome(memoryIssuerStore())).coversThrough).toBe("2026-11");
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    expect(facts(oct)).toMatchObject({ coversThrough: "2026-10", monthsWithIncome: 6 });
    expect(facts(oct)).not.toHaveProperty("month_2026-11_band");
    expect(oct.body.exp).toBe(endOfNextMonth(NOW));
    for (const bad of ["2026-12", "2027-01", "2026-03"]) {
      const res = await handleIssue(JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY"], coversThrough: bad }), issueDeps(db), RAVI);
      expect(res.status).toBe(400);
    }
    expect(db.rows.get(oct.id)!.worker_ref).toBe("ravi");
  });

  it("a new income slip revokes and supersedes the worker's older one", async () => {
    const db = memoryIssuerStore();
    const first = await issueIncome(db, "2026-10");
    const second = await issueIncome(db);
    expect(db.rows.get(first.id)).toMatchObject({ superseded_by: second.id });
    expect(db.rows.get(first.id)!.revoked_at).not.toBeNull();
    expect(db.rows.get(second.id)!.revoked_at).toBeNull();
    const bits = (await db.readBits("1"))!;
    expect(bitIsRevoked(bits, first.body.status.index)).toBe(true);
    expect(bitIsRevoked(bits, second.body.status.index)).toBe(false);
  });

  it("404 when the bank has no income data for the worker", async () => {
    const res = await handleIssue(
      JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY"] }),
      issueDeps(memoryIssuerStore(), { workerIncome: () => undefined }),
      RAVI,
    );
    expect(res.status).toBe(404);
  });
});

// ---------------------------------------------------------------------------

describe("POST /api/revoke (handler)", () => {
  async function setup() {
    const db = memoryIssuerStore();
    const [mine] = await issueSlips(
      { holder: wallet.holder.publicKeys, workerRef: "ravi", slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 3600 }] },
      { store: db, issuer: { id: issuer.id, sk: issuer.sk } },
    );
    const [theirs] = await issueSlips(
      { holder: wallet.holder.publicKeys, workerRef: "someone-else", slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 3600 }] },
      { store: db, issuer: { id: issuer.id, sk: issuer.sk } },
    );
    return { db, mine, theirs };
  }

  it("needs a session, validates strictly, hides other workers' slips", async () => {
    const { db, mine, theirs } = await setup();
    const d = { registry: db };
    expect((await handleRevoke(JSON.stringify({ slipId: mine.id }), d, null)).status).toBe(401);
    for (const raw of ["{", "[]", "null", JSON.stringify({ slipId: mine.id, extra: 1 }), JSON.stringify({ slipId: "short" }), JSON.stringify({ slipId: 5 }), JSON.stringify({})]) {
      expect((await handleRevoke(raw, d, RAVI)).status).toBe(400);
    }
    expect((await handleRevoke(JSON.stringify({ slipId: mine.id, pad: "x".repeat(2000) }), d, RAVI)).status).toBe(413);
    expect((await handleRevoke(JSON.stringify({ slipId: "A".repeat(43) }), d, RAVI))).toEqual({ status: 404, body: { error: "no such slip" } });
    expect((await handleRevoke(JSON.stringify({ slipId: theirs.id }), d, RAVI))).toEqual({ status: 404, body: { error: "no such slip" } });
    expect(db.rows.get(theirs.id)!.revoked_at).toBeNull();
  });

  it("revokes (bit set, revoked_at stamped), is idempotent, and reports the list to republish", async () => {
    const { db, mine } = await setup();
    const onRevoked = vi.fn();
    const res = await handleRevoke(JSON.stringify({ slipId: mine.id }), { registry: db, onRevoked }, RAVI);
    expect(res).toMatchObject({ status: 200, body: { slipId: mine.id, revoked: true, alreadyRevoked: false, status: mine.body.status } });
    expect(onRevoked).toHaveBeenCalledWith("1");
    expect(bitIsRevoked((await db.readBits("1"))!, mine.body.status.index)).toBe(true);
    const stamp = db.rows.get(mine.id)!.revoked_at;
    expect(stamp).not.toBeNull();
    const again = await handleRevoke(JSON.stringify({ slipId: mine.id }), { registry: db }, RAVI);
    expect(again).toMatchObject({ status: 200, body: { alreadyRevoked: true } });
    expect(db.rows.get(mine.id)!.revoked_at).toBe(stamp);
  });

  it("rate-limits per worker and turns store errors into a generic 500", async () => {
    const { db, mine } = await setup();
    expect((await handleRevoke(JSON.stringify({ slipId: mine.id }), { registry: db, allow: () => false }, RAVI)).status).toBe(429);
    const broken = { ...db, getSlip: async () => { throw new Error("db down: secret detail"); } };
    expect(await handleRevoke(JSON.stringify({ slipId: mine.id }), { registry: broken }, RAVI)).toEqual({ status: 500, body: { error: "revocation failed" } });
  });

  it("lists only the worker's own slips, with no claim values", async () => {
    const { db, mine, theirs } = await setup();
    expect((await handleListSlips({ registry: db }, null)).status).toBe(401);
    const res = await handleListSlips({ registry: db }, RAVI);
    expect(res.status).toBe(200);
    const list = (res.body as { slips: { id: string }[] }).slips;
    expect(list.map((s) => s.id)).toEqual([mine.id]);
    expect(JSON.stringify(list)).not.toContain(theirs.id);
    expect(JSON.stringify(list)).not.toContain("ageOver18");
  });
});

// ---------------------------------------------------------------------------

describe("POST /api/income/refresh (handler)", () => {
  const refreshDeps = (db: MemoryIssuerStore, extra: Partial<RefreshDeps> = {}): RefreshDeps => ({
    store: db,
    registry: db,
    issuer: () => issuer,
    workerIncome: getWorkerIncome,
    now: () => NOW,
    ...extra,
  });
  const bodyFor = (slip: Slip) => JSON.stringify({ slip: { body: slip.body, seal: slip.seal }, coversThrough: disclosureNamed(slip, "coversThrough") });

  it("re-issues through the last completed month, new index, same holder; revokes and supersedes the old slip", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    const onRevoked = vi.fn();
    const res = await handleIncomeRefresh(bodyFor(oct), refreshDeps(db, { onRevoked }), RAVI);
    expect(res.status).toBe(200);
    const { slip: nov, supersedes } = res.body as { slip: Slip; supersedes: string };
    expect(supersedes).toBe(oct.id);
    expect(nov.id).toBe(slipIdFromBody(nov.body));
    expect(facts(nov)).toMatchObject({ coversThrough: "2026-11", "month_2026-11_band": "25k-35k", fyToDate_band: "1.5L-2L", monthsWithIncome: 7 });
    expect(nov.body.status.index).not.toBe(oct.body.status.index);
    expect(nov.body.sub).toEqual(oct.body.sub);
    expect(nov.body.exp).toBe(endOfNextMonth(NOW));
    expect(db.rows.get(oct.id)).toMatchObject({ superseded_by: nov.id });
    expect(db.rows.get(nov.id)).toMatchObject({ worker_ref: "ravi", revoked_at: null });
    const bits = (await db.readBits("1"))!;
    expect(bitIsRevoked(bits, oct.body.status.index)).toBe(true);
    expect(bitIsRevoked(bits, nov.body.status.index)).toBe(false);
    expect(onRevoked).toHaveBeenCalledWith("1");

    // Cannot go past the last completed month; the old slip cannot be refreshed twice.
    expect((await handleIncomeRefresh(bodyFor(nov), refreshDeps(db), RAVI)).status).toBe(409);
    expect((await handleIncomeRefresh(bodyFor(oct), refreshDeps(db), RAVI))).toMatchObject({ status: 409, body: { error: expect.stringMatching(/already refreshed/) } });
  });

  it("last month's superseded slip fails at the verifier (revoked)", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    const later = new Date(NOW.getTime() + 60_000); // refreshed a minute later: newer iat
    const nov = ((await handleIncomeRefresh(bodyFor(oct), refreshDeps(db, { now: () => later }), RAVI)).body as { slip: Slip }).slip;
    const pub = createStatusListPublisher(db, { ttlMs: 0 });
    const isRevoked = createStatusChecker((id) => pub.get(id));
    const all = (m: ReturnType<typeof matchRequest>[number]) => [...m.requested.claims, ...m.optionalFacts.filter((f) => !needsSecondApproval(f.name)).map((f) => f.name)];

    const req = lenderRequest();
    expect((await verifyPresentation(await presentTo(req, [oct, nov], all), ctxFor(req, isRevoked))).result).toBe("valid"); // newest by default
    const req2 = lenderRequest();
    const old = await verifyPresentation(await presentTo(req2, [oct, nov], all, { IncomeRecordFY: oct.id }), ctxFor(req2, isRevoked));
    expect(old.result).toBe("revoked");
  });

  it("refuses bad requests without touching the store", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    const before = db.rows.size;
    const d = refreshDeps(db);
    expect((await handleIncomeRefresh(bodyFor(oct), d, null)).status).toBe(401);
    expect((await handleIncomeRefresh(bodyFor(oct), d, { workerId: "someone-else" }))).toEqual({ status: 404, body: { error: "no such slip" } });
    const bad: [string, string][] = [
      ["not JSON", "{"],
      ["extra field", JSON.stringify({ slip: { body: oct.body, seal: oct.seal }, coversThrough: disclosureNamed(oct, "coversThrough"), holder: {} })],
      ["forged coversThrough", JSON.stringify({ slip: { body: oct.body, seal: oct.seal }, coversThrough: makeDisclosure("coversThrough", "2026-05").encoded })],
      ["another disclosure", JSON.stringify({ slip: { body: oct.body, seal: oct.seal }, coversThrough: disclosureNamed(oct, "fy") })],
      ["tampered body", JSON.stringify({ slip: { body: { ...oct.body, exp: oct.body.exp + 1 }, seal: oct.seal }, coversThrough: disclosureNamed(oct, "coversThrough") })],
      ["one seal half", JSON.stringify({ slip: { body: oct.body, seal: { ed25519: oct.seal.ed25519 } }, coversThrough: disclosureNamed(oct, "coversThrough") })],
    ];
    for (const [name, raw] of bad) {
      const res = await handleIncomeRefresh(raw, d, RAVI);
      expect(res.status, name).toBe(400);
    }
    // A slip sealed by someone else's keys.
    const other = generateHybridKeys();
    const fakeSeal = hybridSign(utf8(canonicalize(oct.body)), other.sk);
    expect((await handleIncomeRefresh(JSON.stringify({ slip: { body: oct.body, seal: fakeSeal }, coversThrough: disclosureNamed(oct, "coversThrough") }), d, RAVI)).status).toBe(400);
    // Not an income slip.
    const [age] = await issueSlips(
      { holder: wallet.holder.publicKeys, workerRef: "ravi", slips: [{ type: "AgeOver18", claims: { ageOver18: true, coversThrough: "2026-10" }, ttlSeconds: 3600 }] },
      { store: db, issuer: { id: issuer.id, sk: issuer.sk } },
    );
    expect((await handleIncomeRefresh(bodyFor(age), d, RAVI)).status).toBe(400);
    expect((await handleIncomeRefresh(bodyFor(oct), refreshDeps(db, { allow: () => false }), RAVI)).status).toBe(429);
    expect(db.rows.size).toBe(before + 1); // only the AgeOver18 test slip was added
    expect(db.rows.get(oct.id)!.revoked_at).toBeNull();
  });

  it("losing a race withdraws the new slip", async () => {
    const db = memoryIssuerStore();
    const oct = await issueIncome(db, "2026-10");
    // Another refresh wins between our lookup and our revoke.
    const racing = { ...db, getSlip: db.getSlip, revokeSlip: async (id: string, by?: string) => (by ? "already_superseded" as const : db.revokeSlip(id)) };
    const res = await handleIncomeRefresh(bodyFor(oct), refreshDeps(db, { registry: racing }), RAVI);
    expect(res.status).toBe(409);
    const newest = [...db.rows.values()].find((r) => r.id !== oct.id)!;
    expect(newest.revoked_at).not.toBeNull();
  });

  it("will not cross into a new financial year", async () => {
    const db = memoryIssuerStore();
    const april = new Date("2027-04-10T10:00:00Z"); // last completed month 2027-03
    const mar = await issueIncome(db, "2027-03", april);
    // Pretend it is May: refreshing 2027-03 would give 2027-04, a new FY.
    const res = await handleIncomeRefresh(bodyFor(mar), refreshDeps(db, { now: () => new Date("2027-05-10T10:00:00Z") }), RAVI);
    expect(res).toMatchObject({ status: 409, body: { error: expect.stringMatching(/new FY slip/) } });
  });
});

// ---------------------------------------------------------------------------

describe("optional facts in requests", () => {
  it("the lender asks for base facts, with month bands and exact amounts optional", () => {
    const names = incomeClaimNames(LENDER_FY);
    expect(lender.category).toBe("lending");
    expect(lender.request[0].claims).toEqual(names.base);
    expect(lender.request[0].optional).toEqual([...names.bands, ...names.amounts]);
    expect(parseRequired(lender.request).ok).toBe(true);
  });

  it("parser: optional is a list of distinct names, not overlapping claims, 32 names in total", () => {
    expect(parseRequired([{ type: "AgeOver18", claims: ["a"], optional: ["b"] }])).toEqual({ ok: true, value: [{ type: "AgeOver18", claims: ["a"], optional: ["b"] }] });
    expect(parseRequired([{ type: "AgeOver18", claims: ["a"], optional: [] }])).toEqual({ ok: true, value: [{ type: "AgeOver18", claims: ["a"] }] });
    expect(parseRequired([{ type: "AgeOver18", claims: ["a"], optional: ["a"] }]).ok).toBe(false);
    expect(parseRequired([{ type: "AgeOver18", claims: ["a"], optional: ["b", "b"] }]).ok).toBe(false);
    expect(parseRequired([{ type: "AgeOver18", claims: ["a"], optional: "b" }]).ok).toBe(false);
    expect(parseRequired([{ type: "AgeOver18", claims: ["a"], optional: ["bad name"] }]).ok).toBe(false);
    expect(parseRequired([{ type: "AgeOver18", claims: ["a"], optional: Array.from({ length: 32 }, (_, i) => `o${i}`) }]).ok).toBe(false);
  });

  it("session subset rule: optional facts stay optional; nothing off the verifier's list", () => {
    const store = createSessionStore();
    const create = (required: unknown) => handleCreateSession(JSON.stringify({ verifierId: lender.id, required }), { store });
    expect(create(lender.request).status).toBe(201);
    expect(create([{ type: "IncomeRecordFY", claims: ["fy"] }]).status).toBe(201);
    const promoted = [{ type: "IncomeRecordFY", claims: [...lender.request[0].claims, lender.request[0].optional![0]] }];
    expect(create(promoted).status).toBe(400);
    expect(create([{ type: "IncomeRecordFY", claims: ["fy"], optional: ["name"] }]).status).toBe(400);
    expect(create([{ type: "AgeOver18", claims: ["ageOver18"] }]).status).toBe(400);
  });

  it("bands only by default; an amount only when the holder adds it; holder proof covers what was sent", async () => {
    const db = memoryIssuerStore();
    const slip = await issueIncome(db);
    const req = lenderRequest();
    const matches = matchRequest(req.required, [slip], wallet.holder.publicKeys, NOW);
    expect(matches[0].missing).toEqual([]);
    expect(matches[0].optionalFacts.map((f) => f.name)).toContain("month_2026-11_amount");
    expect(matches[0].optionalFacts.map((f) => f.name)).not.toContain("month_2026-12_band"); // not held yet

    const bands = await verifyPresentation(
      await presentTo(req, [slip], (m) => [...m.requested.claims, ...m.optionalFacts.filter((f) => !needsSecondApproval(f.name)).map((f) => f.name)]),
      ctxFor(req),
    );
    expect(bands.result).toBe("valid");
    expect(bands.claims.IncomeRecordFY).toMatchObject({ "month_2026-04_band": "20k-25k", fyToDate_band: "1.5L-2L" });
    expect(Object.keys(bands.claims.IncomeRecordFY!).some((n) => n.endsWith("_amount"))).toBe(false);

    const req2 = lenderRequest();
    const withAmount = await verifyPresentation(await presentTo(req2, [slip], (m) => [...m.requested.claims, "month_2026-11_band", "month_2026-11_amount"]), ctxFor(req2));
    expect(withAmount.result).toBe("valid");
    expect(withAmount.claims.IncomeRecordFY).toMatchObject({ "month_2026-11_amount": 27_450 });

    // Tampering: add a disclosure after signing -> holder proof no longer covers it.
    const req3 = lenderRequest();
    const p: Presentation = await presentTo(req3, [slip], (m) => m.requested.claims);
    p.slips[0].disclosures.push(disclosureNamed(slip, "month_2026-11_amount"));
    expect((await verifyPresentation(p, ctxFor(req3))).result).toBe("bad_holder_proof");
  });

  it("an unrequested fact is refused; a missing required fact fails", async () => {
    const slip = await issueIncome(memoryIssuerStore());
    const names = incomeClaimNames(LENDER_FY);
    const noAmounts = lenderRequest([{ type: "IncomeRecordFY", claims: names.base, optional: names.bands }]);
    const extra = await verifyPresentation(await presentTo(noAmounts, [slip], (m) => [...m.requested.claims, "month_2026-11_amount"]), ctxFor(noAmounts));
    expect(extra).toMatchObject({ result: "bad_disclosure", detail: expect.stringMatching(/unrequested fact "month_2026-11_amount"/) });

    const req = lenderRequest();
    const missing = await verifyPresentation(await presentTo(req, [slip], (m) => m.requested.claims.filter((c) => c !== "fy")), ctxFor(req));
    expect(missing).toMatchObject({ result: "bad_disclosure", detail: expect.stringMatching(/missing: fy/) });
  });

  it("handlePresent passes the status hook through (revoked slip -> revoked outcome)", async () => {
    const db = memoryIssuerStore();
    const slip = await issueIncome(db);
    await db.revokeSlip(slip.id);
    const pub = createStatusListPublisher(db, { ttlMs: 0 });
    const store = createSessionStore();
    const created = handleCreateSession(JSON.stringify({ verifierId: lender.id, required: lender.request }), { store });
    const s = created.body as { sessionId: string };
    const sess = store.get(s.sessionId);
    if (!sess.ok) throw new Error("no session");
    const req: PresentationRequest = { ...lenderRequest(), sessionId: sess.session.id, nonce: sess.session.nonce };
    const p = await presentTo(req, [slip], (m) => m.requested.claims);
    const res = await handlePresent(s.sessionId, JSON.stringify(p), {
      store,
      issuer: () => ({ issuer: issuer.id, alg: "Ed25519+ML-DSA-65", keys: issuer.publicKeys }),
      now: () => NOW,
      isRevoked: createStatusChecker((id) => pub.get(id)),
    });
    expect(res.body).toMatchObject({ result: "revoked" });
  });
});

describe("wallet keeps and removes superseded slips", () => {
  it("removeSlip deletes only the slip with that recomputed id", async () => {
    const { removeSlip, saveSlips, listSlips } = await import("@/lib/wallet/vault");
    const kv = memoryKV();
    const w = await setupWallet(kv, "246810", { iterations: 1_000 });
    const db = memoryIssuerStore();
    const mk = async () =>
      (await handleIssue(JSON.stringify({ holder: w.holder.publicKeys, types: ["IncomeRecordFY"], coversThrough: "2026-10" }), issueDeps(db), RAVI)).body as { slips: Slip[] };
    const [a] = (await mk()).slips;
    const [b] = (await mk()).slips;
    expect(await saveSlips(kv, w, [a, b])).toBe(2);
    expect(await removeSlip(kv, w, a.id)).toBe(true);
    expect(await removeSlip(kv, w, a.id)).toBe(false);
    expect((await listSlips(kv, w)).map((s) => s.id)).toEqual([b.id]);
  });
});
