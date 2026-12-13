import { describe, it, expect } from "vitest";
import { buildBody, buildSlip, issueSlip, issueSlips, sealBody, slipRow, type SlipRow, type SlipStore } from "@/lib/slips/issue";
import { slipIdFromBody } from "@/lib/slips/id";
import { generateHybridKeys, hybridVerify, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { canonicalize } from "@/lib/crypto/canonical";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";
import { decodeDisclosure, hashDisclosure, verifyDisclosure } from "@/lib/sd/disclosure";
import type { HolderKeys, Slip, SlipBody, StatusRef } from "@/lib/types/slip";

const issuer = generateHybridKeys();
const issuerPk = publicKeysToB64u(issuer.pk);
const holder = publicKeysToB64u(generateHybridKeys().pk) as Required<HolderKeys>;
const ISS = "did:web:issuer.qrypta.local";

const claims = { identityVerified: true, name: "Ravi Kumar", aadhaarMasked: "XXXX XXXX 4417", kycDate: "2026-11-28" };

function make(overrides: Partial<Parameters<typeof buildSlip>[0]> = {}): Slip {
  return buildSlip({
    iss: ISS,
    holder,
    type: "IdentityVerified",
    claims,
    iat: 1_765_000_000,
    exp: 1_796_536_000,
    status: { list: "1", index: 7 },
    sk: issuer.sk,
    ...overrides,
  });
}

const verifyBody = (body: SlipBody, slip: Slip) => hybridVerify(utf8(canonicalize(body)), slip.seal, issuerPk);

describe("buildSlip", () => {
  const slip = make();

  it("has exactly the body fields from the slip format", () => {
    expect(Object.keys(slip.body).sort()).toEqual(["_sd", "alg", "exp", "iat", "iss", "status", "sub", "type"]);
    expect(slip.body).toMatchObject({
      iss: ISS,
      sub: { ed25519: holder.ed25519, mldsa65: holder.mldsa65 },
      iat: 1_765_000_000,
      exp: 1_796_536_000,
      type: "IdentityVerified",
      status: { list: "1", index: 7 },
      alg: "Ed25519+ML-DSA-65",
    });
  });

  it("puts only hashes in the body, one per claim, matching the disclosures", () => {
    expect(slip.disclosures).toHaveLength(Object.keys(claims).length);
    expect(slip.body._sd).toHaveLength(slip.disclosures.length);
    expect([...slip.body._sd].sort()).toEqual(slip.body._sd); // sorted
    expect(new Set(slip.disclosures.map(hashDisclosure))).toEqual(new Set(slip.body._sd));
    for (const d of slip.disclosures) expect(verifyDisclosure(d, slip.body._sd)).not.toBeNull();
    const decoded = Object.fromEntries(slip.disclosures.map((d) => decodeDisclosure(d).slice(1)));
    expect(decoded).toEqual(claims);
    const bodyJson = canonicalize(slip.body);
    for (const v of Object.values(claims)) if (typeof v === "string") expect(bodyJson).not.toContain(v);
  });

  it("uses fresh salts: same claims give different disclosures", () => {
    const again = make();
    expect(again.disclosures).not.toEqual(slip.disclosures);
  });

  it("both seals verify with hybridVerify against the issuer public keys", () => {
    expect(verifyBody(slip.body, slip)).toBe(true);
    expect(fromB64u(slip.seal.ed25519)).toHaveLength(64);
    expect(fromB64u(slip.seal.mldsa65!)).toHaveLength(3309);
  });

  it("fails if either seal half is dropped or corrupted", () => {
    const msg = utf8(canonicalize(slip.body));
    expect(hybridVerify(msg, { ed25519: slip.seal.ed25519 }, issuerPk)).toBe(false);
    const ed = fromB64u(slip.seal.ed25519); ed[3] ^= 1;
    expect(hybridVerify(msg, { ...slip.seal, ed25519: toB64u(ed) }, issuerPk)).toBe(false);
    const pq = fromB64u(slip.seal.mldsa65!); pq[100] ^= 1;
    expect(hybridVerify(msg, { ...slip.seal, mldsa65: toB64u(pq) }, issuerPk)).toBe(false);
  });

  it("fails against a different issuer's keys", () => {
    expect(hybridVerify(utf8(canonicalize(slip.body)), slip.seal, publicKeysToB64u(generateHybridKeys().pk))).toBe(false);
  });

  const other = publicKeysToB64u(generateHybridKeys().pk) as Required<HolderKeys>;
  const tampers: [string, (b: SlipBody) => SlipBody][] = [
    ["iss", (b) => ({ ...b, iss: "did:web:evil.example" })],
    ["sub.ed25519", (b) => ({ ...b, sub: { ...b.sub, ed25519: other.ed25519 } })],
    ["sub.mldsa65", (b) => ({ ...b, sub: { ...b.sub, mldsa65: other.mldsa65 } })],
    ["sub without mldsa65", (b) => ({ ...b, sub: { ed25519: b.sub.ed25519 } })],
    ["iat", (b) => ({ ...b, iat: b.iat - 1 })],
    ["exp", (b) => ({ ...b, exp: b.exp + 1 })],
    ["type", (b) => ({ ...b, type: "AgeOver18" })],
    ["status.list", (b) => ({ ...b, status: { ...b.status, list: "2" } })],
    ["status.index", (b) => ({ ...b, status: { ...b.status, index: b.status.index + 1 } })],
    ["_sd dropped entry", (b) => ({ ...b, _sd: b._sd.slice(1) })],
    ["_sd added entry", (b) => ({ ...b, _sd: [...b._sd, hashDisclosure("eyJ4Ijp0cnVlfQ")] })],
    ["alg", (b) => ({ ...b, alg: "Ed25519" })],
  ];
  it.each(tampers)("tampering %s breaks the seal", (_name, f) => {
    expect(verifyBody(f(structuredClone(slip.body)), slip)).toBe(false);
  });

  it("derives the slip id from the canonical body", () => {
    expect(slip.id).toBe(slipIdFromBody(slip.body));
    expect(slip.id).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(make({ status: { list: "1", index: 8 } }).id).not.toBe(slip.id);
  });

  it("rejects bad inputs", () => {
    expect(() => make({ claims: {} })).toThrow();
    expect(() => make({ exp: 1_765_000_000 })).toThrow();
    expect(() => make({ iss: "" })).toThrow();
    expect(() => make({ holder: { ed25519: holder.ed25519 } as Required<HolderKeys> })).toThrow();
    expect(() => make({ status: { list: "1", index: -1 } })).toThrow();
    expect(() => make({ claims: { x: undefined } })).toThrow();
  });
});

describe("buildBody + sealBody", () => {
  it("buildSlip is buildBody + sealBody over the disclosure hashes", () => {
    const slip = make();
    const body = buildBody({ iss: ISS, holder, type: "IdentityVerified", iat: 1_765_000_000, exp: 1_796_536_000, status: { list: "1", index: 7 }, _sd: [...slip.body._sd].reverse() });
    expect(body).toEqual(slip.body);
    expect(verifyBody(body, { ...slip, seal: sealBody(body, issuer.sk) })).toBe(true);
    expect(() => buildBody({ ...body, holder, status: body.status, _sd: [] })).toThrow();
  });
});

describe("slipRow (what goes into Supabase)", () => {
  const slip = make();
  const row = slipRow(slip);

  it("has only the schema's index fields", () => {
    expect(Object.keys(row).sort()).toEqual(
      ["alg", "expires_at", "holder_ed25519", "holder_mldsa65", "id", "issued_at", "status_index", "status_list", "type", "worker_ref", "covers_through"].sort(),
    );
    expect(row).toMatchObject({
      id: slip.id,
      type: "IdentityVerified",
      holder_ed25519: holder.ed25519,
      holder_mldsa65: holder.mldsa65,
      status_list: "1",
      status_index: 7,
      alg: "Ed25519+ML-DSA-65",
      issued_at: new Date(1_765_000_000_000).toISOString(),
      expires_at: new Date(1_796_536_000_000).toISOString(),
      worker_ref: null,
      covers_through: null,
    });
    expect(slipRow(slip, "ravi").worker_ref).toBe("ravi");
  });

  it("contains no claim values, disclosures, salts or hashes", () => {
    const json = JSON.stringify(row);
    for (const d of slip.disclosures) {
      const [salt, name, value] = decodeDisclosure(d);
      expect(json).not.toContain(d);
      expect(json).not.toContain(salt);
      expect(json).not.toContain(name);
      if (typeof value === "string") expect(json).not.toContain(value);
    }
    for (const h of slip.body._sd) expect(json).not.toContain(h);
    expect(json).not.toContain(slip.seal.ed25519);
  });
});

describe("issueSlip with a mocked store", () => {
  function memoryStore() {
    let next = 0;
    const rows: SlipRow[] = [];
    const store: SlipStore = {
      allocateStatusIndexes: async (n): Promise<StatusRef[]> => Array.from({ length: n }, () => ({ list: "1", index: next++ })),
      insertSlips: async (r) => { rows.push(...r); },
    };
    return { store, rows };
  }

  it("allocates distinct status indexes, signs, and records rows without claim values", async () => {
    const { store, rows } = memoryStore();
    const deps = { store, issuer: { id: ISS, sk: issuer.sk } };
    const now = new Date("2026-12-13T10:00:00Z");
    const a = await issueSlip({ type: "IdentityVerified", holder, claims, ttlSeconds: 3600, now }, deps);
    const b = await issueSlip({ type: "AgeOver18", holder, claims: { ageOver18: true }, ttlSeconds: 3600, now }, deps);
    expect(a.body.status.index).toBe(0);
    expect(b.body.status.index).toBe(1);
    expect(a.body.iat).toBe(Math.floor(now.getTime() / 1000));
    expect(a.body.exp - a.body.iat).toBe(3600);
    expect(verifyBody(a.body, a)).toBe(true);
    expect(verifyBody(b.body, b)).toBe(true);
    expect(rows.map((r) => r.id)).toEqual([a.id, b.id]);
    expect(JSON.stringify(rows)).not.toContain("Ravi");
    expect(JSON.stringify(rows)).not.toContain("4417");
  });

  it("issueSlips reserves one range and writes all rows in a single insert", async () => {
    const { store, rows } = memoryStore();
    const calls: number[] = [];
    const spyStore: SlipStore = {
      allocateStatusIndexes: async (n) => { calls.push(n); return store.allocateStatusIndexes(n); },
      insertSlips: async (r) => { calls.push(-r.length); return store.insertSlips(r); },
    };
    const slips = await issueSlips(
      { holder, slips: [
        { type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 60 },
        { type: "IdentityVerified", claims, ttlSeconds: 60 },
        { type: "BankAccountVerified", claims: { account: "XXXX4821" }, ttlSeconds: 60 },
      ] },
      { store: spyStore, issuer: { id: ISS, sk: issuer.sk } },
    );
    expect(calls).toEqual([3, -3]); // one allocation of 3, one insert of 3
    expect(slips.map((x) => x.body.status.index)).toEqual([0, 1, 2]);
    expect(rows.map((r) => r.id)).toEqual(slips.map((x) => x.id));
    for (const x of slips) expect(verifyBody(x.body, x)).toBe(true);
  });

  it("a failure on any one type inserts nothing", async () => {
    const { store, rows } = memoryStore();
    const deps = { store, issuer: { id: ISS, sk: issuer.sk } };
    // Second slip has a non-JSON claim value: makeDisclosure throws while building.
    await expect(
      issueSlips({ holder, slips: [
        { type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 60 },
        { type: "IdentityVerified", claims: { bad: undefined }, ttlSeconds: 60 },
      ] }, deps),
    ).rejects.toThrow();
    // A failing insert surfaces as an error too (and the store writes all or nothing).
    const failing: SlipStore = { allocateStatusIndexes: store.allocateStatusIndexes, insertSlips: async () => { throw new Error("db down"); } };
    await expect(issueSlips({ holder, slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 60 }] }, { ...deps, store: failing })).rejects.toThrow("db down");
    expect(rows).toHaveLength(0);
  });

  it("does not write a row if signing input is invalid", async () => {
    const { store, rows } = memoryStore();
    await expect(
      issueSlip({ type: "AgeOver18", holder, claims: {}, ttlSeconds: 3600 }, { store, issuer: { id: ISS, sk: issuer.sk } }),
    ).rejects.toThrow();
    await expect(
      issueSlip({ type: "AgeOver18", holder, claims, ttlSeconds: 0 }, { store, issuer: { id: ISS, sk: issuer.sk } }),
    ).rejects.toThrow();
    expect(rows).toHaveLength(0);
  });
});
