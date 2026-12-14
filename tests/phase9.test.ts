// Phase 9: demo reset (memory store), slip / presentation sizes, tamper demo, health phase.
import { describe, it, expect } from "vitest";
import { generateHybridKeys, hybridSign, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { buildSlip } from "@/lib/slips/issue";
import { ISSUER_STATUS_LIST } from "@/lib/slips/store";
import { buildPresentation } from "@/lib/presentation/build";
import { createSessionStore } from "@/lib/presentation/session-store";
import { handleCreateSession, handleGetRequest, handlePollSession, handlePresent, type CreatedSession } from "@/lib/presentation/session-handler";
import { b64uDecodedBytes, formatBytes, jsonBytes, QR_MAX_BYTES, qrComparison, qrMultiple, slipSizes, utf8Length } from "@/lib/presentation/size";
import { flipOneByte, TAMPER_KINDS, tamperTest } from "@/lib/slips/tamper";
import { countSetBits, DEMO_STATUS_LIST, describeTables, memoryDemoStore, resetDemo, type MemoryDemoState } from "@/lib/demo/reset";
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { HYBRID_ALG, type HolderKeys, type PresentationRequest } from "@/lib/types/slip";
import type { IssuerInfo } from "@/lib/slips/check";
import { GET as health } from "@/app/api/health/route";

const ISS = "did:web:issuer.qrypta.local";
const issuer = generateHybridKeys();
const issuerKeys = publicKeysToB64u(issuer.pk) as Required<HolderKeys>;
const holderPair = generateHybridKeys();
const holder = publicKeysToB64u(holderPair.pk) as Required<HolderKeys>;

const slipOf = (type: "AgeOver18" | "DrivingLicenceValid", claims: Record<string, unknown>, index: number) =>
  buildSlip({ iss: ISS, holder, type, claims, iat: 1_765_000_000, exp: 1_996_536_000, status: { list: "1", index }, sk: issuer.sk });

// ---------- demo reset ----------

function seeded(): MemoryDemoState {
  const bits = new Uint8Array(16_384);
  bits[0] = 0b1010_0000;
  bits[12] = 0xff;
  return {
    fraudAlerts: [
      { id: 1, eventId: 1 },
      { id: 2, eventId: null },
    ],
    verificationEvents: [{ id: 1 }, { id: 2 }, { id: 3 }],
    reissueNonces: ["n1", "n2"],
    slips: [
      { id: "old-income", supersededBy: "new-income" },
      { id: "new-income", supersededBy: null },
      { id: "legacy", supersededBy: "upgraded" },
      { id: "upgraded", supersededBy: null },
    ],
    statusLists: new Map([["1", { bits, nextIndex: 170 }]]),
  };
}

describe("demo reset", () => {
  it("uses the issuer's status list id", () => {
    expect(DEMO_STATUS_LIST).toBe(ISSUER_STATUS_LIST);
  });

  it("counts set bits", () => {
    expect(countSetBits(new Uint8Array([0, 1, 0xff, 0b1010]))).toBe(11);
  });

  it("dry run reports the state and changes nothing", async () => {
    const store = memoryDemoStore(seeded());
    const before = JSON.stringify({ ...store.state, statusLists: [...store.state.statusLists.entries()].map(([k, v]) => [k, [...v.bits], v.nextIndex]) });
    const r = await resetDemo(store, { apply: false });
    expect(r.applied).toBe(false);
    expect(r.after).toBeNull();
    expect(r.deleted).toBeNull();
    expect(r.before).toEqual({
      fraudAlerts: 2,
      verificationEvents: 3,
      reissueNonces: 2,
      slips: 4,
      supersededLinks: 2,
      statusList: { id: "1", bytes: 16_384, nextIndex: 170, setBits: 10 },
    });
    const after = JSON.stringify({ ...store.state, statusLists: [...store.state.statusLists.entries()].map(([k, v]) => [k, [...v.bits], v.nextIndex]) });
    expect(after).toBe(before);
    expect(describeTables(r.before).join("\n")).toContain("next_index 170, 10 revoked bits, 131072 bits long");
  });

  it("--yes clears every table, zeroes the bits, next_index 0, keeps the length", async () => {
    const store = memoryDemoStore(seeded());
    const r = await resetDemo(store, { apply: true });
    expect(r.applied).toBe(true);
    expect(r.deleted).toEqual({ fraudAlerts: 2, verificationEvents: 3, reissueNonces: 2, slips: 4, supersededLinks: 2 });
    expect(r.after).toEqual({
      fraudAlerts: 0,
      verificationEvents: 0,
      reissueNonces: 0,
      slips: 0,
      supersededLinks: 0,
      statusList: { id: "1", bytes: 16_384, nextIndex: 0, setBits: 0 },
    });
    const list = store.state.statusLists.get("1")!;
    expect(list.bits.length).toBe(16_384);
    expect(list.bits.every((b) => b === 0)).toBe(true);
  });

  it("clears superseded_by before deleting slips (the self foreign key)", async () => {
    const store = memoryDemoStore(seeded());
    await expect(store.deleteSlips()).rejects.toThrow(/superseded_by/);
    const calls: string[] = [];
    const traced = Object.fromEntries(
      Object.entries(store).map(([k, v]) => [k, typeof v === "function" ? async (...a: unknown[]) => (calls.push(k), (v as (...x: unknown[]) => unknown)(...a)) : v]),
    ) as unknown as typeof store;
    await resetDemo(traced, { apply: true });
    expect(calls).toEqual([
      "read",
      "deleteFraudAlerts",
      "deleteVerificationEvents",
      "deleteReissueNonces",
      "clearSupersededLinks",
      "deleteSlips",
      "resetStatusList",
      "read",
    ]);
  });

  it("a failure part-way leaves the status list bits untouched", async () => {
    const store = memoryDemoStore(seeded());
    store.deleteReissueNonces = async () => {
      throw new Error("network down");
    };
    await expect(resetDemo(store, { apply: true })).rejects.toThrow("network down");
    const list = store.state.statusLists.get("1")!;
    expect(list.nextIndex).toBe(170);
    expect(countSetBits(list.bits)).toBe(10);
  });

  it("a fresh database without the list row resets the tables and skips the list", async () => {
    const state = seeded();
    state.statusLists.clear();
    const r = await resetDemo(memoryDemoStore(state), { apply: true });
    expect(r.after?.statusList).toBeNull();
    expect(r.after?.slips).toBe(0);
    expect(describeTables(r.after!).join("\n")).toContain("not created yet");
  });

  it("deleting events cascades to their alerts, like the database", async () => {
    const store = memoryDemoStore(seeded());
    await store.deleteVerificationEvents();
    expect(store.state.fraudAlerts).toEqual([{ id: 2, eventId: null }]);
  });
});

// ---------- sizes ----------

describe("size maths", () => {
  it("measures UTF-8 bytes, not characters", () => {
    expect(utf8Length("abc")).toBe(3);
    expect(utf8Length("₹")).toBe(3);
    expect(jsonBytes({ a: "₹" })).toBe(utf8Length('{"a":"₹"}'));
  });

  it("decodes base64url lengths", () => {
    expect(b64uDecodedBytes(undefined)).toBe(0);
    expect(b64uDecodedBytes("")).toBe(0);
    expect(b64uDecodedBytes(holder.ed25519)).toBe(32);
    expect(b64uDecodedBytes(holder.mldsa65)).toBe(1952);
  });

  it("compares against the largest QR (version 40-L, 2,953 bytes)", () => {
    expect(QR_MAX_BYTES).toBe(2953);
    expect(qrMultiple(2953)).toBe(1);
    expect(qrMultiple(19_800)).toBe(6.7);
    expect(formatBytes(1952)).toBe("1,952 B");
    expect(formatBytes(19_800)).toBe("19.8 KB");
    expect(qrComparison(19_800)).toBe("19.8 KB = 6.7× what one QR can hold (2,953 B)");
  });

  it("slip sizes come from the real slip", () => {
    const slip = slipOf("AgeOver18", { ageOver18: true, dobYear: 1998 }, 3);
    const s = slipSizes(slip);
    expect(s.sealEd25519).toBe(64);
    expect(s.sealMldsa65).toBe(3309);
    expect(s.holderEd25519).toBe(32);
    expect(s.holderMldsa65).toBe(1952);
    expect(s.disclosureCount).toBe(2);
    expect(s.disclosures).toBe(slip.disclosures.join("").length);
    expect(s.body).toBe(utf8(canonicalize(slip.body)).length);
    expect(s.slip).toBe(JSON.stringify(slip).length);
    expect(s.slip).toBeGreaterThan(QR_MAX_BYTES);
    // A legacy slip: one seal, no ML-DSA key.
    const legacy = { ...slip, seal: { ed25519: slip.seal.ed25519 }, body: { ...slip.body, sub: { ed25519: holder.ed25519 } } };
    expect(slipSizes(legacy)).toMatchObject({ sealMldsa65: 0, holderMldsa65: 0 });
  });

  it("a two-slip presentation is several QRs, and the verifier poll records its size", async () => {
    const info: IssuerInfo = { issuer: ISS, alg: HYBRID_ALG, keys: issuerKeys };
    const store = createSessionStore();
    const deps = { store, issuer: () => info };
    const required = [
      { type: "AgeOver18" as const, claims: ["ageOver18"] },
      { type: "DrivingLicenceValid" as const, claims: ["licenceValid"] },
    ];
    const created = handleCreateSession(JSON.stringify({ verifierId: "swiftdrop-delivery", required }), deps).body as CreatedSession;
    const req = handleGetRequest(created.sessionId, deps).body as PresentationRequest;
    const age = slipOf("AgeOver18", { ageOver18: true }, 1);
    const dl = slipOf("DrivingLicenceValid", { licenceValid: true }, 2);
    const p = await buildPresentation(
      req,
      [
        { slip: age, disclosures: age.disclosures },
        { slip: dl, disclosures: dl.disclosures },
      ],
      { publicKeys: holder, sign: async (m: Uint8Array) => hybridSign(m, holderPair.sk) },
    );
    const body = JSON.stringify(p);
    const bytes = utf8Length(body);
    expect(bytes).toBeGreaterThan(12_000);
    expect(qrMultiple(bytes)).toBeGreaterThan(4);
    const r = await handlePresent(created.sessionId, body, deps);
    expect(r.status).toBe(200);
    // The wallet's response carries only the verdict, never the size bookkeeping.
    expect(Object.keys(r.body as object).sort()).toEqual(["detail", "result"]);
    const polled = handlePollSession(created.sessionId, created.pollToken, deps).body as { status: string; outcome: { presentationBytes?: number } };
    expect(polled.status).toBe("done");
    expect(polled.outcome.presentationBytes).toBe(bytes);
  });
});

// ---------- tamper demo ----------

describe("tamper demo (§7.8 step 4)", () => {
  const slip = slipOf("AgeOver18", { ageOver18: true }, 9);

  it("flips exactly one byte", () => {
    const msg = utf8(canonicalize(slip.body));
    const f = flipOneByte(msg);
    expect(f.bytes.length).toBe(msg.length);
    expect([...f.bytes].filter((b, i) => b !== msg[i])).toHaveLength(1);
    expect(f.to).not.toBe(f.from);
    expect([0x22, 0x5c]).not.toContain(f.to);
  });

  it("every tamper is rejected; dropping one seal leaves the other verifying on its own", () => {
    const r = Object.fromEntries(TAMPER_KINDS.map((k) => [k, tamperTest(slip, issuerKeys, k)]));
    for (const k of TAMPER_KINDS) expect(r[k].accepted).toBe(false);
    expect(r.flip_body_byte.seals).toEqual({ ed25519: false, mldsa65: false });
    expect(r.drop_mldsa65.seals).toEqual({ ed25519: true, mldsa65: false });
    expect(r.drop_ed25519.seals).toEqual({ ed25519: false, mldsa65: true });
  });

  it("does not modify the slip it tests", () => {
    const before = JSON.stringify(slip);
    for (const k of TAMPER_KINDS) tamperTest(slip, issuerKeys, k);
    expect(JSON.stringify(slip)).toBe(before);
  });
});

describe("health", () => {
  it("reports phase 9", async () => {
    expect(await (await health()).json()).toEqual({ ok: true, phase: 9 });
  });
});
