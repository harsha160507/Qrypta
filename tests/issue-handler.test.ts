import { describe, it, expect, vi } from "vitest";
import { handleIssue, type IssueAuth, type IssueDeps } from "@/lib/slips/issue-handler";
import { parseIssueRequest, ISSUABLE_TYPES } from "@/lib/slips/issue-request";
import type { SlipRow, SlipStore } from "@/lib/slips/issue";
import { generateHybridKeys, hybridVerify, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { canonicalize } from "@/lib/crypto/canonical";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";
import { decodeDisclosure, verifyDisclosure } from "@/lib/sd/disclosure";
import { getWorker } from "@/lib/issuer/mock-workers";
import type { Slip } from "@/lib/types/slip";
import { createRateLimiter } from "@/lib/http/rate-limit";

const issuer = generateHybridKeys();
const issuerPk = publicKeysToB64u(issuer.pk);
const holder = publicKeysToB64u(generateHybridKeys().pk) as { ed25519: string; mldsa65: string };
const ravi = getWorker("ravi")!;

function deps(overrides: Partial<IssueDeps> = {}) {
  let next = 100;
  const rows: SlipRow[] = [];
  const store: SlipStore = {
    allocateStatusIndexes: vi.fn(async (n: number) => Array.from({ length: n }, () => ({ list: "1", index: next++ }))),
    insertSlips: vi.fn(async (r: SlipRow[]) => { rows.push(...r); }),
  };
  const d: IssueDeps = {
    store,
    issuer: () => ({ id: "did:web:issuer.qrypta.local", sk: issuer.sk }),
    workerClaims: (id) => getWorker(id)?.claims,
    now: () => new Date("2026-12-13T10:00:00Z"),
    ...overrides,
  };
  return { d, rows, store };
}

const good = { holder, types: ["AgeOver18", "DrivingLicenceValid"] };
const RAVI: IssueAuth = { workerId: "ravi" };
const post = (body: unknown, d = deps().d, auth: IssueAuth | null = RAVI) =>
  handleIssue(typeof body === "string" ? body : JSON.stringify(body), d, auth);

describe("parseIssueRequest", () => {
  it("accepts a well-formed request", () => {
    const r = parseIssueRequest(good);
    expect(r.ok).toBe(true);
  });

  const smallOrder = toB64u(Uint8Array.from([1, ...new Array(31).fill(0)])); // identity point
  const notOnCurve = (() => {
    // y = 2 is not the y-coordinate of any curve point.
    const b = new Uint8Array(32); b[0] = 2; return toB64u(b);
  })();
  // 32 bytes = 43 chars; the last char carries 2 unused bits. Setting one gives a
  // second spelling of the same bytes, which must be refused.
  const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = ALPHA.indexOf(holder.ed25519.at(-1)!);
  const nonCanonical = holder.ed25519.slice(0, -1) + ALPHA[last ^ 1];

  const bad: [string, unknown][] = [
    ["non-object", []],
    ["null", null],
    ["unknown field", { ...good, claims: { ageOver18: true } }],
    ["workerId in the body (comes from the session)", { ...good, workerId: "ravi" }],
    ["missing holder", { ...good, holder: undefined }],
    ["holder extra field", { ...good, holder: { ...holder, rsa: "x" } }],
    ["holder missing mldsa65", { ...good, holder: { ed25519: holder.ed25519 } }],
    ["ed25519 not base64url", { ...good, holder: { ...holder, ed25519: holder.ed25519.replace(/.$/, "+") } }],
    ["ed25519 31 bytes", { ...good, holder: { ...holder, ed25519: toB64u(fromB64u(holder.ed25519).slice(1)) } }],
    ["ed25519 33 bytes", { ...good, holder: { ...holder, ed25519: toB64u(new Uint8Array(33)) } }],
    ["ed25519 small order", { ...good, holder: { ...holder, ed25519: smallOrder } }],
    ["ed25519 not on curve", { ...good, holder: { ...holder, ed25519: notOnCurve } }],
    ["ml-dsa 1951 bytes", { ...good, holder: { ...holder, mldsa65: toB64u(fromB64u(holder.mldsa65).slice(1)) } }],
    ["ml-dsa as number", { ...good, holder: { ...holder, mldsa65: 5 } }],
    ["types missing", { ...good, types: undefined }],
    ["types empty", { ...good, types: [] }],
    ["types not array", { ...good, types: "AgeOver18" }],
    ["unknown type", { ...good, types: ["Superuser"] }],
    ["coversThrough without the income type", { ...good, coversThrough: "2026-10" }],
    ["coversThrough not a month", { ...good, types: ["IncomeRecordFY"], coversThrough: "2026-13" }],
    ["coversThrough as number", { ...good, types: ["IncomeRecordFY"], coversThrough: 202610 }],
    ["duplicate type", { ...good, types: ["AgeOver18", "AgeOver18"] }],
    ["too many types", { ...good, types: [...ISSUABLE_TYPES, "AgeOver18"] }],
  ];
  it.each(bad)("rejects %s", (_n, body) => {
    expect(parseIssueRequest(body).ok).toBe(false);
  });

  it("rejects a non-canonical base64url spelling of a valid key", () => {
    expect(fromB64u(nonCanonical)).toEqual(fromB64u(holder.ed25519));
    const r = parseIssueRequest({ ...good, holder: { ...holder, ed25519: nonCanonical } });
    expect(r).toEqual({ ok: false, error: "holder.ed25519 is not canonical base64url" });
  });
});

describe("handleIssue", () => {
  it("issues one sealed slip per type, with Ravi's claims from the server", async () => {
    const { d, rows } = deps();
    const res = await post({ ...good, types: [...ISSUABLE_TYPES] }, d);
    expect(res.status).toBe(200);
    const slips = (res.body as { slips: Slip[] }).slips;
    expect(slips.map((s) => s.body.type)).toEqual([...ISSUABLE_TYPES]);
    for (const s of slips) {
      expect(hybridVerify(utf8(canonicalize(s.body)), s.seal, issuerPk)).toBe(true);
      expect(s.body.sub).toEqual(holder);
      for (const disc of s.disclosures) expect(verifyDisclosure(disc, s.body._sd)).not.toBeNull();
      const claims = Object.fromEntries(s.disclosures.map((x) => decodeDisclosure(x).slice(1)));
      expect(claims).toEqual(ravi.claims[s.body.type as keyof typeof ravi.claims]);
      expect(s.body.exp - s.body.iat).toBe(365 * 24 * 3600);
    }
    expect(new Set(slips.map((s) => s.body.status.index)).size).toBe(slips.length);
    expect(rows).toHaveLength(slips.length);
  });

  it("allocates once and inserts once for a multi-type request", async () => {
    const { d, store } = deps();
    await post({ ...good, types: [...ISSUABLE_TYPES] }, d);
    expect(store.allocateStatusIndexes).toHaveBeenCalledTimes(1);
    expect(store.allocateStatusIndexes).toHaveBeenCalledWith(ISSUABLE_TYPES.length);
    expect(store.insertSlips).toHaveBeenCalledTimes(1);
  });

  it("inserts nothing if building any one slip fails", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const { d, store, rows } = deps({
      workerClaims: (id) => {
        const c = getWorker(id)?.claims;
        return c && { ...c, IdentityVerified: { broken: Number.NaN } };
      },
    });
    const res = await post({ ...good, types: ["AgeOver18", "IdentityVerified"] }, d);
    expect(res.status).toBe(500);
    expect(store.insertSlips).not.toHaveBeenCalled();
    expect(rows).toHaveLength(0);
    spy.mockRestore();
  });

  it("writes Supabase rows with no claim values", async () => {
    const { d, rows } = deps();
    const res = await post({ ...good, types: [...ISSUABLE_TYPES] }, d);
    const slips = (res.body as { slips: Slip[] }).slips;
    // Key and id fields are exactly the holder's public keys and the body hash (base64url
    // text could contain short values like "MH" by chance); check everything else by content.
    rows.forEach((r, i) => {
      expect(r.holder_ed25519).toBe(holder.ed25519);
      expect(r.holder_mldsa65).toBe(holder.mldsa65);
      expect(r.id).toBe(slips[i].id);
    });
    const json = JSON.stringify(rows.map(({ holder_ed25519: _e, holder_mldsa65: _m, id: _id, ...rest }) => rest));
    for (const typeClaims of Object.values(ravi.claims)) {
      for (const [name, v] of Object.entries(typeClaims)) {
        expect(json).not.toContain(`"${name}"`);
        if (typeof v === "string") expect(json).not.toContain(v);
      }
    }
    expect(json).not.toContain("Ravi");
  });

  it("identity slip carries only the last 4 Aadhaar digits", async () => {
    const res = await post({ ...good, types: ["IdentityVerified"] });
    const slip = (res.body as { slips: Slip[] }).slips[0];
    const values = slip.disclosures.map((x) => decodeDisclosure(x)[2]);
    const aadhaar = values.find((v) => typeof v === "string" && v.includes("XXXX")) as string;
    expect(aadhaar.replace(/\D/g, "")).toHaveLength(4);
  });

  it.each([
    ["invalid JSON", "{not json", 400],
    ["validation failure", JSON.stringify({ ...good, types: ["Superuser"] }), 400],
    ["oversized body", JSON.stringify({ ...good, pad: "x".repeat(20_000) }), 413],
  ])("returns an error for %s and touches no store", async (_n, raw, status) => {
    const { d, store } = deps();
    const res = await handleIssue(raw as string, d, RAVI);
    expect(res.status).toBe(status);
    expect(store.allocateStatusIndexes).not.toHaveBeenCalled();
    expect(store.insertSlips).not.toHaveBeenCalled();
  });

  it("rejects client-supplied claim values", async () => {
    const res = await post({ ...good, claims: { ageOver18: false } });
    expect(res.status).toBe(400);
  });

  it("returns a generic 500 when the issuer keys or the database fail", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const noKeys = await post(good, deps({ issuer: () => { throw new Error("ISSUER_ED25519_SK is not set"); } }).d);
    expect(noKeys).toEqual({ status: 500, body: { error: "issuance failed" } });
    const failing: SlipStore = { allocateStatusIndexes: async () => { throw new Error("db down"); }, insertSlips: async () => {} };
    const noDb = await post(good, deps({ store: failing }).d);
    expect(noDb).toEqual({ status: 500, body: { error: "issuance failed" } });
    spy.mockRestore();
  });
});

describe("handleIssue: bank login session (phase 3)", () => {
  it("returns 401 without a session and touches no store", async () => {
    const { d, store } = deps();
    const res = await post(good, d, null);
    expect(res).toEqual({ status: 401, body: { error: "bank login required" } });
    expect(store.allocateStatusIndexes).not.toHaveBeenCalled();
  });

  it("takes the worker id from the session, not the body", async () => {
    const workerClaims = vi.fn((id: string) => getWorker(id)?.claims);
    const { d } = deps({ workerClaims });
    const res = await post(good, d, { workerId: "ravi" });
    expect(res.status).toBe(200);
    expect(workerClaims).toHaveBeenCalledWith("ravi");
    // A body naming a worker is refused outright, even one matching the session.
    const withId = await post({ ...good, workerId: "ravi" }, deps().d, { workerId: "ravi" });
    expect(withId.status).toBe(400);
  });

  it("returns 404 for a session whose worker has no KYC record", async () => {
    const { d, store } = deps();
    const res = await post(good, d, { workerId: "nobody" });
    expect(res.status).toBe(404);
    expect(store.insertSlips).not.toHaveBeenCalled();
  });

  it("rate-limits issuance per worker with 429", async () => {
    const limiter = createRateLimiter({ limit: 2, windowMs: 60_000, now: () => 0 });
    const { d, store } = deps({ allowIssue: (w) => limiter.hit(w) });
    expect((await post(good, d)).status).toBe(200);
    expect((await post(good, d)).status).toBe(200);
    const third = await post(good, d);
    expect(third.status).toBe(429);
    expect(store.insertSlips).toHaveBeenCalledTimes(2);
  });
});
