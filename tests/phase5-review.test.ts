// Phase 5 review fixes: atomic supersede, refresh vs concurrent revoke, expiry, older
// coversThrough, refresh jump, incomplete income records, approval gate, cache race.
import { describe, it, expect, beforeAll, vi } from "vitest";
import { toB64u } from "@/lib/crypto/encoding";
import { getWorkerIncome } from "@/lib/issuer/mock-transactions";
import { getWorker } from "@/lib/issuer/mock-workers";
import { loadIssuerKeys, type IssuerKeys } from "@/lib/issuer/keys";
import { matchRequest } from "@/lib/presentation/build";
import { initialTicks, shareSelection } from "@/lib/presentation/selection";
import { getVerifier } from "@/lib/presentation/verifiers";
import { decodeDisclosure } from "@/lib/sd/disclosure";
import { undisclosedMonths } from "@/lib/slips/income";
import { handleIncomeRefresh, type RefreshDeps } from "@/lib/slips/income-refresh";
import type { SlipRow } from "@/lib/slips/issue";
import { handleIssue, type IssueDeps } from "@/lib/slips/issue-handler";
import { memoryIssuerStore, type MemoryIssuerStore, type SlipRegistry } from "@/lib/slips/registry";
import { isRevoked as bitIsRevoked, createList } from "@/lib/status-list/bitstring";
import { createStatusListPublisher } from "@/lib/status-list/publish";
import type { Slip } from "@/lib/types/slip";
import { memoryKV } from "@/lib/wallet/storage";
import { setupWallet, type OpenWallet } from "@/lib/wallet/vault";

const seed = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));
const NOW = new Date("2026-12-13T10:00:00Z");
const RAVI = { workerId: "ravi" };
let issuer: IssuerKeys;
let wallet: OpenWallet;

beforeAll(async () => {
  process.env.ISSUER_ID = "did:web:issuer.qrypta.test";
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
const refreshDeps = (db: MemoryIssuerStore, extra: Partial<RefreshDeps> = {}): RefreshDeps => ({
  store: db,
  registry: db,
  issuer: () => issuer,
  workerIncome: getWorkerIncome,
  now: () => NOW,
  ...extra,
});
async function issueIncome(db: MemoryIssuerStore, coversThrough?: string, now = NOW) {
  return handleIssue(
    JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY"], ...(coversThrough ? { coversThrough } : {}) }),
    issueDeps(db, { now: () => now }),
    RAVI,
  );
}
async function income(db: MemoryIssuerStore, coversThrough?: string, now = NOW): Promise<Slip> {
  const res = await issueIncome(db, coversThrough, now);
  expect(res.status).toBe(200);
  return (res.body as { slips: Slip[] }).slips[0];
}
const disclosureNamed = (slip: Slip, name: string) => slip.disclosures.find((d) => decodeDisclosure(d)[1] === name)!;
const covers = (slip: Slip) => decodeDisclosure(disclosureNamed(slip, "coversThrough"))[2];
const refreshBody = (slip: Slip) => JSON.stringify({ slip: { body: slip.body, seal: slip.seal }, coversThrough: disclosureNamed(slip, "coversThrough") });

/** Plain income rows straight into the store (bulk, no crypto). */
async function fakeIncomeRows(db: MemoryIssuerStore, n: number, worker: string, issuedAt: string): Promise<SlipRow[]> {
  const refs = await db.allocateStatusIndexes(n);
  const rows: SlipRow[] = refs.map((r, i) => ({
    id: `${worker}-${i}`.padEnd(43, "x"),
    type: "IncomeRecordFY",
    holder_ed25519: "e",
    holder_mldsa65: "m",
    status_list: r.list,
    status_index: r.index,
    alg: "Ed25519+ML-DSA-65",
    issued_at: issuedAt,
    expires_at: "2027-01-31T18:29:59.000Z",
    worker_ref: worker,
    covers_through: "2026-09",
  }));
  await db.insertSlips(rows);
  return rows;
}

describe("fix 1: supersede is one atomic call, uncapped, and never strands issued slips", () => {
  it("supersedes every older live income slip (more than any list cap), not later ones or other workers'", async () => {
    const db = memoryIssuerStore();
    const old = await fakeIncomeRows(db, 150, "ravi", "2026-12-01T00:00:00.000Z");
    const later = await fakeIncomeRows(db, 1, "ravi-later", "2027-01-01T00:00:00.000Z");
    db.rows.get(later[0].id)!.worker_ref = "ravi"; // issued after the new slip: left alone
    const theirs = await fakeIncomeRows(db, 2, "mallory", "2026-12-01T00:00:00.000Z");
    const onRevoked = vi.fn();
    const res = await handleIssue(JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY"] }), issueDeps(db, { onRevoked }), RAVI);
    expect(res.status).toBe(200);
    const fresh = (res.body as { slips: Slip[] }).slips[0];
    const bits = (await db.readBits("1"))!;
    for (const r of old) {
      expect(db.rows.get(r.id)).toMatchObject({ superseded_by: fresh.id });
      expect(bitIsRevoked(bits, r.status_index)).toBe(true);
    }
    expect(db.rows.get(later[0].id)).toMatchObject({ superseded_by: null, revoked_at: null });
    for (const r of theirs) expect(db.rows.get(r.id)).toMatchObject({ superseded_by: null, revoked_at: null });
    expect(bitIsRevoked(bits, fresh.body.status.index)).toBe(false);
    expect(onRevoked).toHaveBeenCalledWith("1");
  });

  it("a supersede failure after insert is logged and the slips are still returned", async () => {
    const db = memoryIssuerStore();
    const broken: SlipRegistry = { ...db, supersedeIncome: async () => { throw new Error("db down"); } };
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const res = await handleIssue(JSON.stringify({ holder: wallet.holder.publicKeys, types: ["IncomeRecordFY", "AgeOver18"] }), issueDeps(db, { registry: broken }), RAVI);
    expect(res.status).toBe(200);
    expect((res.body as { slips: Slip[] }).slips).toHaveLength(2);
    expect(err).toHaveBeenCalled();
    err.mockRestore();
  });

  it("supersedeIncome refuses an id that is not this worker's income slip", async () => {
    const db = memoryIssuerStore();
    const s = await income(db);
    await expect(db.supersedeIncome("mallory", s.id)).rejects.toThrow();
  });
});

describe("fix 2: refresh vs a concurrent revoke", () => {
  it("revoke_slip with a successor answers already_revoked for a revoked slip and changes nothing", async () => {
    const db = memoryIssuerStore();
    const s = await income(db, "2026-10");
    await db.revokeSlip(s.id);
    expect(await db.revokeSlip(s.id, "B".repeat(43))).toBe("already_revoked");
    expect(db.rows.get(s.id)!.superseded_by).toBeNull();
  });

  it("old slip revoked between lookup and supersede: the new slip is withdrawn, 409", async () => {
    const db = memoryIssuerStore();
    const oct = await income(db, "2026-10");
    const racing: SlipRegistry = {
      ...db,
      revokeSlip: async (id, by) => {
        if (by) await db.revokeSlip(id); // /api/revoke lands first
        return db.revokeSlip(id, by);
      },
    };
    const res = await handleIncomeRefresh(refreshBody(oct), refreshDeps(db, { registry: racing }), RAVI);
    expect(res).toMatchObject({ status: 409, body: { error: expect.stringMatching(/revoked/) } });
    const live = [...db.rows.values()].filter((r) => r.revoked_at === null);
    expect(live).toHaveLength(0);
    expect(db.rows.get(oct.id)!.superseded_by).toBeNull();
  });

  it("revoking the old slip throws: the new slip is withdrawn, 500", async () => {
    const db = memoryIssuerStore();
    const oct = await income(db, "2026-10");
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const failing: SlipRegistry = {
      ...db,
      revokeSlip: async (id, by) => {
        if (by) throw new Error("db down");
        return db.revokeSlip(id, by);
      },
    };
    const res = await handleIncomeRefresh(refreshBody(oct), refreshDeps(db, { registry: failing }), RAVI);
    expect(res).toEqual({ status: 500, body: { error: "refresh failed" } });
    const fresh = [...db.rows.values()].find((r) => r.id !== oct.id)!;
    expect(fresh.revoked_at).not.toBeNull();
    expect(bitIsRevoked((await db.readBits("1"))!, fresh.status_index)).toBe(true);
    err.mockRestore();
  });
});

describe("fix 3: an expired slip cannot be refreshed", () => {
  it("409 and nothing issued", async () => {
    const db = memoryIssuerStore();
    const oct = await income(db, "2026-10");
    const n = db.rows.size;
    const afterExpiry = new Date(oct.body.exp * 1000 + 1000);
    const res = await handleIncomeRefresh(refreshBody(oct), refreshDeps(db, { now: () => afterExpiry }), RAVI);
    expect(res).toMatchObject({ status: 409, body: { error: expect.stringMatching(/expired/) } });
    expect(db.rows.size).toBe(n);
  });
});

describe("fix 4: no older income slip while a live one covers a later month", () => {
  it("409, nothing written; same month or later is fine; an expired later slip does not block", async () => {
    const db = memoryIssuerStore();
    const nov = await income(db, "2026-11");
    const n = db.rows.size;
    const res = await issueIncome(db, "2026-10");
    expect(res).toMatchObject({ status: 409, body: { error: expect.stringMatching(/2026-11/) } });
    expect(db.rows.size).toBe(n);
    expect(db.rows.get(nov.id)!.revoked_at).toBeNull();
    expect((await issueIncome(db, "2026-11")).status).toBe(200);

    const db2 = memoryIssuerStore();
    const later = await income(db2, "2026-11");
    db2.rows.get(later.id)!.expires_at = "2026-12-01T00:00:00.000Z";
    expect((await issueIncome(db2, "2026-10")).status).toBe(200);
  });

  it("refresh refuses a coversThrough that disagrees with the bank's record", async () => {
    const db = memoryIssuerStore();
    const oct = await income(db, "2026-10");
    db.rows.get(oct.id)!.covers_through = "2026-09";
    expect((await handleIncomeRefresh(refreshBody(oct), refreshDeps(db), RAVI)).status).toBe(400);
  });
});

describe("fix 11: refresh jumps to the last completed month within the slip's FY", () => {
  it("Aug -> Nov in one call", async () => {
    const db = memoryIssuerStore();
    const aug = await income(db, "2026-08");
    const res = await handleIncomeRefresh(refreshBody(aug), refreshDeps(db), RAVI);
    expect(res.status).toBe(200);
    expect(covers((res.body as { slip: Slip }).slip)).toBe("2026-11");
  });

  it("after the FY ended: Jan -> Mar (end of that FY), not into the new FY", async () => {
    const db = memoryIssuerStore();
    const jan = await income(db, "2027-01", new Date("2027-04-05T10:00:00Z")); // exp end of May
    const may = new Date("2027-05-10T10:00:00Z");
    const res = await handleIncomeRefresh(refreshBody(jan), refreshDeps(db, { now: () => may }), RAVI);
    expect(res.status).toBe(200);
    expect(covers((res.body as { slip: Slip }).slip)).toBe("2027-03");
  });
});

describe("fix 5: incomplete income records are flagged", () => {
  it("lists covered months whose band was not shared", () => {
    const facts = { fy: "2026-27", coversThrough: "2026-07", "month_2026-04_band": "20k-25k", "month_2026-06_band": "0k-5k", "month_2026-08_band": "x" };
    expect(undisclosedMonths(facts)).toEqual(["2026-05", "2026-07"]);
    expect(undisclosedMonths({ ...facts, "month_2026-05_band": "a", "month_2026-07_band": "b" })).toEqual([]);
    expect(undisclosedMonths({ coversThrough: "2026-07" })).toBeNull();
    expect(undisclosedMonths({ fy: "2026-27", coversThrough: "nope" })).toBeNull();
  });
});

describe("fix 12: the approval gate is enforced when building the selection", () => {
  it("amounts are never preselected and never sent without approval, even if ticked", async () => {
    const db = memoryIssuerStore();
    const slip = await income(db);
    const lender = getVerifier("quickcash-lending")!;
    const matches = matchRequest(lender.request, [slip], wallet.holder.publicKeys, NOW);
    const ticks = initialTicks(matches);
    expect([...ticks.IncomeRecordFY!].some((n) => n.endsWith("_amount"))).toBe(false);
    expect(ticks.IncomeRecordFY!.has("month_2026-04_band")).toBe(true);

    const allTicked = { IncomeRecordFY: new Set([...ticks.IncomeRecordFY!, "month_2026-11_amount", "not_requested"]) };
    const unapproved = shareSelection(matches, allTicked, {}).IncomeRecordFY!;
    expect(unapproved.some((n) => n.endsWith("_amount"))).toBe(false);
    expect(unapproved).not.toContain("not_requested");
    expect(unapproved).toContain("fy");

    const approved = shareSelection(matches, allTicked, { IncomeRecordFY: true }).IncomeRecordFY!;
    expect(approved).toContain("month_2026-11_amount");
    expect(approved).not.toContain("not_requested");
    expect(approved.indexOf("fy")).toBeLessThan(approved.indexOf("month_2026-04_band")); // request order
  });
});

describe("fix 7: a failed read does not evict a newer cache entry", () => {
  it("only the failing entry is dropped", async () => {
    let t = 0;
    let call = 0;
    let rejectFirst!: (e: Error) => void;
    const pub = createStatusListPublisher(
      {
        readBits: () => {
          call++;
          if (call === 1) return new Promise<Uint8Array>((_, rej) => (rejectFirst = rej));
          return Promise.resolve(createList(64));
        },
      },
      { ttlMs: 1000, now: () => t },
    );
    const first = pub.get("1");
    t = 2000; // first entry stale: a second read replaces it
    await pub.get("1");
    rejectFirst(new Error("slow failure"));
    await expect(first).rejects.toThrow();
    await pub.get("1"); // still served from the second entry
    expect(call).toBe(2);
  });
});
