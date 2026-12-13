// Phase 7 adversarial tests (independent tester pass). Tries to break POST /api/reissue,
// the challenge store, the cutoff policy, the wallet-side upgradeSlip and checkSlip's legacy
// fields. Tests marked "regression" covered defects found in testing, now fixed.
import { describe, it, expect, beforeAll, beforeEach } from "vitest";
import { NextRequest } from "next/server";
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalize } from "@/lib/crypto/canonical";
import { classicalSign } from "@/lib/crypto/classical";
import { toB64u, utf8 } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridSign, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { loadIssuerKeys, type IssuerKeys } from "@/lib/issuer/keys";
import { getWorker } from "@/lib/issuer/mock-workers";
import { buildPresentation, pickDisclosures } from "@/lib/presentation/build";
import { presentationMessage } from "@/lib/presentation/message";
import { verifyPresentation } from "@/lib/presentation/verify";
import { signReissue, upgradeSlip, UpgradeRefused, type FetchLike, type NewKeySigner, type OldKeySigner } from "@/lib/reissue/build";
import { handleReissue, MAX_CLOCK_SKEW_MS, type ReissueDeps } from "@/lib/reissue/handler";
import { isClassicalSlip, reissueMessage, type SignedReissueRequest } from "@/lib/reissue/message";
import { createChallenger, memoryNonceStore, NONCE_TTL_MS } from "@/lib/reissue/nonces";
import { classicalCutoff, classicalWindowOpen } from "@/lib/reissue/policy";
import { checkSlip, type IssuerInfo } from "@/lib/slips/check";
import { slipIdFromBody } from "@/lib/slips/id";
import { buildBody, issueSlips, sealBody } from "@/lib/slips/issue";
import { handleLegacyIssue, legacySlipRow } from "@/lib/slips/legacy";
import { memoryIssuerStore, type MemoryIssuerStore } from "@/lib/slips/registry";
import { decodeDisclosure } from "@/lib/sd/disclosure";
import { createStatusChecker, createStatusListPublisher } from "@/lib/status-list/publish";
import { HYBRID_ALG, type HolderKeys, type PresentationRequest, type Slip, type SlipBody } from "@/lib/types/slip";
import { memoryKV } from "@/lib/wallet/storage";
import type { LegacySigner } from "@/lib/wallet/keys";
import { legacyHolder, setupWallet, type OpenWallet } from "@/lib/wallet/vault";

type Keys = Required<HolderKeys>;
const seed = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));
const NOW = new Date("2026-12-14T10:00:00Z");
const CUTOFF = new Date("2028-01-01T00:00:00Z");
const RAVI = { workerId: "ravi" };

let issuer: IssuerKeys;
let info: IssuerInfo;

beforeAll(() => {
  process.env.ISSUER_ID = "did:web:issuer.qrypta.adv";
  process.env.ISSUER_ED25519_SK = seed();
  process.env.ISSUER_MLDSA65_SK = seed();
  process.env.SESSION_SECRET = seed();
  process.env.REISSUE_CLASSICAL_CUTOFF = "2027-12-31";
  issuer = loadIssuerKeys(process.env);
  info = { issuer: issuer.id, alg: HYBRID_ALG, keys: issuer.publicKeys };
});

const hybridSigner = (): NewKeySigner & { sk: ReturnType<typeof generateHybridKeys>["sk"] } => {
  const k = generateHybridKeys();
  return { publicKeys: publicKeysToB64u(k.pk) as Keys, sign: async (m) => hybridSign(m, k.sk), sk: k.sk };
};
const edSigner = () => {
  const sk = ed25519.utils.randomSecretKey();
  const publicKey = toB64u(ed25519.getPublicKey(sk));
  return { sk, publicKey, signer: { kind: "classical", publicKey, sign: async (m: Uint8Array) => toB64u(ed25519.sign(m, sk)) } as OldKeySigner };
};

interface W {
  db: MemoryIssuerStore;
  nonces: ReturnType<typeof memoryNonceStore>;
  wallet: OpenWallet;
  legacy: LegacySigner;
  slips: Slip[];
  deps: (x?: Partial<ReissueDeps>) => ReissueDeps;
  oldKey: () => OldKeySigner;
  nonce: (at?: Date) => Promise<string>;
}

async function world(): Promise<W> {
  const db = memoryIssuerStore();
  const nonces = memoryNonceStore();
  const kv = memoryKV();
  const wallet = await setupWallet(kv, "246810", { iterations: 1_000 });
  const legacy = (await legacyHolder(kv, wallet, { create: true }))!;
  const res = await handleLegacyIssue(
    JSON.stringify({ holder: { ed25519: legacy.publicKey }, types: ["AgeOver18", "DrivingLicenceValid", "IdentityVerified"] }),
    { store: db, issuer: () => ({ id: issuer.id, sk: issuer.sk }), workerClaims: (id) => getWorker(id)?.claims, classicalCutoff: CUTOFF, now: () => NOW },
    RAVI,
  );
  if (res.status !== 200) throw new Error(JSON.stringify(res.body));
  const deps = (x: Partial<ReissueDeps> = {}): ReissueDeps => ({
    store: db,
    registry: db,
    issuer: () => issuer,
    consumeNonce: (n, t) => nonces.consume(n, t),
    classicalCutoff: CUTOFF,
    now: () => NOW,
    ...x,
  });
  return {
    db,
    nonces,
    wallet,
    legacy,
    slips: res.body.slips,
    deps,
    oldKey: () => ({ kind: "classical", ...legacy }),
    nonce: async (at = NOW) => (await createChallenger(nonces)(at)).nonce,
  };
}

const sign = async (w: W, slip: Slip | { body: SlipBody; seal: Slip["seal"] } = w.slips[0], oldKey = w.oldKey(), newKey: NewKeySigner = w.wallet.holder, ts = NOW.getTime(), at = NOW) =>
  signReissue(slip, oldKey, newKey, { nonce: await w.nonce(at), issuerId: issuer.id, timestamp: ts });

const post = (w: W, body: SignedReissueRequest | string, x?: Partial<ReissueDeps>) => handleReissue(typeof body === "string" ? body : JSON.stringify(body), w.deps(x));

/** Insert an issuer-sealed body as a row, the way the bank would have. */
async function seedRow(db: MemoryIssuerStore, body: SlipBody, workerRef = "ravi") {
  const id = slipIdFromBody(body);
  await db.insertSlips([
    {
      id,
      type: body.type,
      holder_ed25519: body.sub.ed25519,
      holder_mldsa65: body.sub.mldsa65 ?? null,
      status_list: body.status.list,
      status_index: body.status.index,
      alg: body.alg,
      issued_at: new Date(body.iat * 1000).toISOString(),
      expires_at: new Date(body.exp * 1000).toISOString(),
      worker_ref: workerRef,
      covers_through: null,
    },
  ]);
  return id;
}

// ---------------------------------------------------------------------------------------------

describe("cross-protocol signatures are not accepted as sigOld / sigNew", () => {
  it("a presentation holder proof by the same keys over the same nonce is not a reissue signature", async () => {
    const w = await world();
    const s = await sign(w);
    // The new hybrid key signs a presentation that echoes the reissue nonce as its nonce.
    const pres = presentationMessage({ sessionId: "x".repeat(22), nonce: s.request.nonce, verifierId: issuer.id, slips: [{ body: s.request.oldSlip.body, disclosures: [] }] });
    const r = await post(w, { ...s, sigNew: await w.wallet.holder.sign(pres) });
    expect(r).toMatchObject({ status: 403, body: { reason: "bad_new_signature" } });
  });

  it("the legacy key's signature over a presentation message is not sigOld", async () => {
    const w = await world();
    const s = await sign(w);
    const pres = presentationMessage({ sessionId: "x".repeat(22), nonce: s.request.nonce, verifierId: issuer.id, slips: [{ body: s.request.oldSlip.body, disclosures: [] }] });
    const r = await post(w, { ...s, sigOld: { ed25519: await w.legacy.sign(pres) } });
    expect(r).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });
  });

  it("the issuer's own seal on the old slip is not sigOld (wrong key, wrong bytes)", async () => {
    const w = await world();
    const s = await sign(w);
    expect(await post(w, { ...s, sigOld: s.request.oldSlip.seal })).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });
  });

  it("a sigOld for slip A does not authorise slip B (same old key, same nonce)", async () => {
    const w = await world();
    const a = await sign(w, w.slips[0]);
    const forB = { ...a, request: { ...a.request, oldSlip: { body: w.slips[1].body, seal: w.slips[1].seal } } };
    expect(await post(w, forB)).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });
  });

  it("signatures from an earlier request (other nonce / timestamp) do not carry over", async () => {
    const w = await world();
    const first = await sign(w);
    const second = await sign(w, undefined, undefined, undefined, NOW.getTime() + 1);
    expect(await post(w, { ...second, sigOld: first.sigOld })).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });
    const third = await sign(w);
    expect(await post(w, { ...third, sigNew: first.sigNew })).toMatchObject({ status: 403, body: { reason: "bad_new_signature" } });
  });

  it("a reissue sigNew cannot serve as a presentation holder proof", async () => {
    const w = await world();
    const s = await sign(w);
    const ok = await post(w, s);
    expect(ok.status).toBe(200);
    if (ok.status !== 200) return;
    const upgraded: Slip = { ...ok.body.slip, disclosures: [...w.slips[0].disclosures] };
    const req: Pick<PresentationRequest, "sessionId" | "nonce" | "verifierId"> = { sessionId: "s".repeat(22), nonce: s.request.nonce, verifierId: "swiftdrop-delivery" };
    const p = await buildPresentation(req, [{ slip: upgraded, disclosures: pickDisclosures(upgraded, ["ageOver18"]) }], w.wallet.holder);
    const pub = createStatusListPublisher(w.db, { ttlMs: 0 });
    const ctx = {
      ...req,
      required: [{ type: "AgeOver18" as const, claims: ["ageOver18"] }],
      issuer: info,
      now: NOW,
      isRevoked: createStatusChecker((id) => pub.get(id)),
    };
    expect((await verifyPresentation(p, ctx)).result).toBe("valid");
    expect((await verifyPresentation({ ...p, holderProof: s.sigNew }, ctx)).result).toBe("bad_holder_proof");
  });
});

describe("legacy slips never pass the verifier", () => {
  it("as-is, with alg relabelled hybrid, or with a borrowed ML-DSA half", async () => {
    const w = await world();
    const legacy = w.slips[0];
    // Build a valid presentation of an honestly upgraded slip, then swap in legacy variants.
    const s = await sign(w);
    const ok = await post(w, s);
    if (ok.status !== 200) throw new Error("upgrade failed");
    const upgraded: Slip = { ...ok.body.slip, disclosures: [...legacy.disclosures] };
    const req = { sessionId: "s".repeat(22), nonce: seed(), verifierId: "swiftdrop-delivery" };
    const ctx = { ...req, required: [{ type: "AgeOver18" as const, claims: ["ageOver18"] }], issuer: info, now: NOW, isRevoked: async () => false };
    const p = await buildPresentation(req, [{ slip: upgraded, disclosures: pickDisclosures(upgraded, ["ageOver18"]) }], w.wallet.holder);
    const variants: SlipBody[] = [legacy.body, { ...legacy.body, alg: HYBRID_ALG }, { ...legacy.body, alg: HYBRID_ALG, sub: w.wallet.holder.publicKeys }];
    for (const body of variants) {
      for (const seal of [legacy.seal, { ed25519: legacy.seal.ed25519, mldsa65: ok.body.slip.seal.mldsa65 }]) {
        const v = await verifyPresentation({ ...p, slips: [{ body, seal, disclosures: pickDisclosures(legacy, ["ageOver18"]) }] }, ctx);
        expect(v.result).toBe("failed_seal");
        expect(Object.keys(v.claims ?? {})).toHaveLength(0);
      }
    }
  });
});

describe("alg / sub mix-ups on the upgrade path", () => {
  it("relabelling a legacy body hybrid (or vice versa) breaks the bank's own seal", async () => {
    const w = await world();
    const s = await sign(w);
    const relabel = { ...s, request: { ...s.request, oldSlip: { ...s.request.oldSlip, body: { ...s.request.oldSlip.body, alg: HYBRID_ALG } as SlipBody } } };
    expect(await post(w, relabel)).toMatchObject({ status: 400, body: { reason: "bad_seal" } });
    // Hybrid slip relabelled legacy and stripped of its ML-DSA half.
    const k = hybridSigner();
    const [hs] = await issueSlips({ holder: k.publicKeys, now: NOW, workerRef: "ravi", slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 3600 }] }, { store: w.db, issuer });
    const down = { body: { ...hs.body, alg: "Ed25519" } as SlipBody, seal: { ed25519: hs.seal.ed25519 } as Slip["seal"] };
    const r = await post(w, await signReissue(down, { kind: "hybrid", publicKeys: k.publicKeys, sign: k.sign }, hybridSigner(), { nonce: await w.nonce(), issuerId: issuer.id, timestamp: NOW.getTime() }));
    expect(r).toMatchObject({ status: 400, body: { reason: "bad_seal" } });
  });

  it("a double seal missing its ML-DSA half on a hybrid slip is refused", async () => {
    const w = await world();
    const k = hybridSigner();
    const [hs] = await issueSlips({ holder: k.publicKeys, now: NOW, workerRef: "ravi", slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 3600 }] }, { store: w.db, issuer });
    const stripped = { body: hs.body, seal: { ed25519: hs.seal.ed25519 } as Slip["seal"] };
    const r = await post(w, await signReissue(stripped, { kind: "hybrid", publicKeys: k.publicKeys, sign: k.sign }, hybridSigner(), { nonce: await w.nonce(), issuerId: issuer.id, timestamp: NOW.getTime() }));
    expect(r).toMatchObject({ status: 400, body: { reason: "bad_seal" } });
  });

  it("legacy alg body bound to a HYBRID sub: classical path (window), but sigOld must be both halves", async () => {
    const w = await world();
    const k = hybridSigner();
    const [status] = await w.db.allocateStatusIndexes(1);
    const iat = Math.floor(NOW.getTime() / 1000) - 100;
    const body: SlipBody = { ...w.slips[0].body, sub: k.publicKeys, iat, exp: iat + 86_400, status, alg: "Ed25519" };
    const seal = { ed25519: classicalSign(utf8(canonicalize(body)), issuer.sk.ed25519) } as Slip["seal"];
    await seedRow(w.db, body);
    expect(isClassicalSlip(body)).toBe(true);
    const old: OldKeySigner = { kind: "hybrid", publicKeys: k.publicKeys, sign: k.sign };
    const s = await signReissue({ body, seal }, old, hybridSigner(), { nonce: await w.nonce(), issuerId: issuer.id, timestamp: NOW.getTime() });
    expect(await post(w, s, { now: () => CUTOFF })).toMatchObject({ status: 403, body: { reason: "classical_cutoff" } });
    expect(await post(w, { ...s, sigOld: { ed25519: s.sigOld.ed25519 } })).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });
    const s2 = await signReissue({ body, seal }, old, hybridSigner(), { nonce: await w.nonce(), issuerId: issuer.id, timestamp: NOW.getTime() });
    expect((await post(w, s2)).status).toBe(200);
  });

  it("hybrid alg body bound to an Ed25519-only sub counts as classical (cutoff applies)", async () => {
    const w = await world();
    const ed = edSigner();
    const [status] = await w.db.allocateStatusIndexes(1);
    const iat = Math.floor(NOW.getTime() / 1000) - 100;
    const body: SlipBody = { ...w.slips[0].body, sub: { ed25519: ed.publicKey }, iat, exp: iat + 86_400, status, alg: HYBRID_ALG };
    const seal = sealBody(body, issuer.sk);
    await seedRow(w.db, body);
    expect(isClassicalSlip(body)).toBe(true);
    const s = await signReissue({ body, seal }, ed.signer, hybridSigner(), { nonce: await w.nonce(), issuerId: issuer.id, timestamp: NOW.getTime() });
    expect(await post(w, s, { classicalCutoff: null })).toMatchObject({ status: 403, body: { reason: "classical_cutoff" } });
    expect((await post(w, s)).status).toBe(200);
  });
});

describe("new holder keys: malformed and weak points", () => {
  const swapEd = (s: SignedReissueRequest, ed: string) => ({ ...s, request: { ...s.request, newHolderKeys: { ...s.request.newHolderKeys, ed25519: ed } } });

  it("small-order and non-canonical Ed25519 points are 400 and do not consume the nonce", async () => {
    const w = await world();
    const s = await sign(w);
    const identity = new Uint8Array(32);
    identity[0] = 1; // y = 1: the neutral element (small order)
    const nonCanonical = new Uint8Array(32).fill(0xff);
    nonCanonical[0] = 0xed;
    nonCanonical[31] = 0x7f; // y = p, encodes 0 non-canonically
    const order2 = new Uint8Array(32);
    order2[0] = 0xec;
    order2.fill(0xff, 1, 31);
    order2[31] = 0x7f; // y = p - 1: the point of order 2
    for (const bad of [identity, nonCanonical, order2, new Uint8Array(32)]) {
      expect((await post(w, swapEd(s, toB64u(bad)))).status).toBe(400);
    }
    expect(w.nonces.rows.get(s.request.nonce)!.used).toBe(false);
    expect((await post(w, s)).status).toBe(200);
  });

  it("a right-sized but junk ML-DSA key fails at sigNew (and burns the nonce)", async () => {
    const w = await world();
    const junk = { ...hybridSigner(), publicKeys: { ...w.wallet.holder.publicKeys, mldsa65: toB64u(crypto.getRandomValues(new Uint8Array(1952))) } };
    const s = await signReissue(w.slips[0], w.oldKey(), { publicKeys: junk.publicKeys, sign: w.wallet.holder.sign }, { nonce: await w.nonce(), issuerId: issuer.id, timestamp: NOW.getTime() });
    expect(await post(w, s)).toMatchObject({ status: 403, body: { reason: "bad_new_signature" } });
    expect(w.nonces.rows.get(s.request.nonce)!.used).toBe(true);
    expect(w.db.rows.get(w.slips[0].id)!.superseded_by).toBeNull();
  });

  it("swapping only the ML-DSA half of the new keys fails at sigOld", async () => {
    const w = await world();
    const s = await sign(w);
    const evil = hybridSigner();
    const request = { ...s.request, newHolderKeys: { ...s.request.newHolderKeys, mldsa65: evil.publicKeys.mldsa65 } };
    expect(await post(w, { ...s, request })).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });
  });
});

describe("nonce consumption semantics", () => {
  it("refusals before the nonce step leave it unused; after it, it is burnt", async () => {
    const w = await world();
    const s = await sign(w);
    const n = () => w.nonces.rows.get(s.request.nonce)!.used;
    await post(w, { ...s, request: { ...s.request, issuerId: "did:web:other" } });
    expect(n()).toBe(false);
    await post(w, { ...s, request: { ...s.request, oldSlip: { ...s.request.oldSlip, seal: w.slips[1].seal } } });
    expect(n()).toBe(false);
    await post(w, s, { now: () => new Date(NOW.getTime() + MAX_CLOCK_SKEW_MS + 1) }); // stale
    expect(n()).toBe(false);
    // A bad old signature burns it: the honest retry with the same nonce is refused.
    expect((await post(w, { ...s, sigOld: { ed25519: s.sigNew.ed25519 } })).status).toBe(403);
    expect(n()).toBe(true);
    expect(await post(w, s)).toMatchObject({ status: 409, body: { reason: "bad_nonce" } });
  });

  it("nonce expiry boundary: last ms before expiresAt works, expiresAt itself does not", async () => {
    const w = await world();
    const ch = createChallenger(w.nonces);
    const a = await ch(NOW);
    const b = await ch(NOW);
    const justBefore = new Date(a.expiresAt - 1);
    const atExp = new Date(a.expiresAt);
    expect(await w.nonces.consume(a.nonce, justBefore)).toBe(true);
    expect(await w.nonces.consume(b.nonce, atExp)).toBe(false);
  });

  it("a nonce is not tied to a slip, but each one upgrades exactly one", async () => {
    const w = await world();
    const nonce = await w.nonce();
    const a = await signReissue(w.slips[0], w.oldKey(), w.wallet.holder, { nonce, issuerId: issuer.id, timestamp: NOW.getTime() });
    const b = await signReissue(w.slips[1], w.oldKey(), w.wallet.holder, { nonce, issuerId: issuer.id, timestamp: NOW.getTime() });
    const [ra, rb] = await Promise.all([post(w, a), post(w, b)]);
    expect([ra.status, rb.status].sort()).toEqual([200, 409]);
  });

  it("nonces are 43-char base64url and unique", async () => {
    const n = memoryNonceStore();
    const ch = createChallenger(n);
    const got = new Set<string>();
    for (let i = 0; i < 200; i++) got.add((await ch(NOW)).nonce);
    expect(got.size).toBe(200);
    for (const x of got) expect(x).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("the challenger purges expired nonces at most once per interval", async () => {
    const n = memoryNonceStore();
    const ch = createChallenger(n, { purgeEveryMs: 60_000 });
    await ch(new Date(0));
    await ch(new Date(2 * 3600_000)); // purges nonces expired before t-60min
    await Promise.resolve();
    expect(n.rows.size).toBe(1);
  });
});

describe("clock skew and cutoff edges", () => {
  it("timestamp exactly MAX_CLOCK_SKEW_MS away is accepted, one ms more is stale (both directions)", async () => {
    const w = await world();
    expect((await post(w, await sign(w, w.slips[0], undefined, undefined, NOW.getTime() + MAX_CLOCK_SKEW_MS))).status).toBe(200);
    expect((await post(w, await sign(w, w.slips[1], undefined, undefined, NOW.getTime() - MAX_CLOCK_SKEW_MS))).status).toBe(200);
    expect(await post(w, await sign(w, w.slips[2], undefined, undefined, NOW.getTime() + MAX_CLOCK_SKEW_MS + 1))).toMatchObject({ body: { reason: "stale" } });
    expect(await post(w, await sign(w, w.slips[2], undefined, undefined, NOW.getTime() - MAX_CLOCK_SKEW_MS - 1))).toMatchObject({ body: { reason: "stale" } });
  });

  it("cutoff: 1 ms before is open, the instant itself is closed", async () => {
    const w = await world();
    const before = new Date(CUTOFF.getTime() - 1);
    // Push the slip's exp past the cutoff so expiry does not interfere.
    const s1 = await sign(w, w.slips[0], undefined, undefined, before.getTime(), before);
    expect(await post(w, s1, { now: () => CUTOFF })).toMatchObject({ status: 403, body: { reason: "classical_cutoff" } });
    const r = await post(w, s1, { now: () => before });
    // exp of the legacy seed is ~2 months after NOW, so at `before` it is expired: either way
    // the window check passed (not 403 classical_cutoff).
    expect(r.status === 200 || (r.body as { reason?: string }).reason === "expired").toBe(true);
    expect((r.body as { reason?: string }).reason).not.toBe("classical_cutoff");
  });

  it("policy parsing edge cases", () => {
    expect(classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: " 2027-12-31 " })!.toISOString()).toBe("2028-01-01T00:00:00.000Z");
    expect(classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: "2028-02-29" })!.toISOString()).toBe("2028-03-01T00:00:00.000Z");
    expect(classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: "2027-02-29" })).toBeNull();
    expect(classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: "2027-13-01" })).toBeNull();
    expect(classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: "2027-12-31Tgarbage" })).toBeNull();
    expect(classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: "2027-12-31T00:00:00Z" })!.toISOString()).toBe("2027-12-31T00:00:00.000Z");
    expect(classicalWindowOpen(new Date(NaN), NOW)).toBe(false);
  });

  // BUG (low): src/lib/reissue/policy.ts:23-25 accepts an ISO date-time WITHOUT a zone
  // ("2027-12-31T00:00:00") and Date.parse reads it in the SERVER'S LOCAL time zone, so the
  // cutoff instant depends on the host TZ (IST host: 2027-12-30T18:30Z; UTC host: 2027-12-31T00:00Z).
  // The date-only form is explicitly UTC; a zone-less date-time should be UTC too, or refused (null).
  it("regression (fixed in review): a zone-less ISO cutoff does not depend on the server time zone", () => {
    const c = classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: "2027-12-31T00:00:00" });
    expect(c === null || c.toISOString() === "2027-12-31T00:00:00.000Z").toBe(true);
  });
});

describe("concurrency", () => {
  it("parallel upgrades of different slips with distinct nonces all succeed, distinct indexes", async () => {
    const w = await world();
    const reqs = await Promise.all(w.slips.map((s) => sign(w, s)));
    const out = await Promise.all(reqs.map((r) => post(w, r)));
    expect(out.map((o) => o.status)).toEqual([200, 200, 200]);
    const newIdx = out.map((o) => (o.status === 200 ? o.body.slip.body.status.index : -1));
    const oldIdx = w.slips.map((s) => s.body.status.index);
    expect(new Set([...newIdx, ...oldIdx]).size).toBe(6);
    for (const s of w.slips) expect(w.db.rows.get(s.id)!.revoked_at).not.toBeNull();
  });

  it("eight parallel upgrades of one slip to different keys: exactly one live successor", async () => {
    const w = await world();
    const reqs = await Promise.all(Array.from({ length: 8 }, () => sign(w, w.slips[0], undefined, hybridSigner())));
    const out = await Promise.all(reqs.map((r) => post(w, r)));
    expect(out.filter((o) => o.status === 200)).toHaveLength(1);
    expect(out.filter((o) => o.status === 409)).toHaveLength(7);
    const live = [...w.db.rows.values()].filter((r) => r.alg === HYBRID_ALG && r.revoked_at === null);
    expect(live).toHaveLength(1);
    expect(w.db.rows.get(w.slips[0].id)!.superseded_by).toBe(live[0].id);
    // Any loser that got as far as inserting its slip had it withdrawn (revoked, no successor role).
    for (const r of w.db.rows.values()) if (r.alg === HYBRID_ALG && r.id !== live[0].id) expect(r.revoked_at).not.toBeNull();
  });

  it("an upgrade racing a revoke: revoke wins -> new slip withdrawn, 409 revoked", async () => {
    const w = await world();
    const s = await sign(w);
    const registry = {
      ...w.db,
      getSlip: w.db.getSlip,
      revokeSlip: async (id: string, by?: string) => {
        if (by !== undefined) await w.db.revokeSlip(id); // bank revokes it in between
        return w.db.revokeSlip(id, by);
      },
    };
    const r = await post(w, s, { registry: registry as typeof w.db });
    expect(r).toMatchObject({ status: 409, body: { reason: "revoked" } });
    expect([...w.db.rows.values()].filter((x) => x.alg === HYBRID_ALG && x.revoked_at === null)).toHaveLength(0);
  });

  it("revoking the old slip throws -> 500 and the new slip is withdrawn", async () => {
    const w = await world();
    const registry = { ...w.db, revokeSlip: async (id: string, by?: string) => { if (by !== undefined) throw new Error("db down"); return w.db.revokeSlip(id); } };
    const r = await post(w, await sign(w), { registry: registry as typeof w.db });
    expect(r.status).toBe(500);
    expect([...w.db.rows.values()].filter((x) => x.alg === HYBRID_ALG && x.revoked_at === null)).toHaveLength(0);
    expect(w.db.rows.get(w.slips[0].id)!.revoked_at).toBeNull();
  });
});

describe("income slips and the upgrade", () => {
  async function incomeWorld() {
    const db = memoryIssuerStore();
    const nonces = memoryNonceStore();
    const oldK = hybridSigner();
    const [a] = await issueSlips(
      { holder: oldK.publicKeys, now: NOW, workerRef: "ravi", slips: [{ type: "IncomeRecordFY", claims: { fy: "2026-27", coversThrough: "2026-10" }, ttlSeconds: 40 * 86400, coversThrough: "2026-10" }] },
      { store: db, issuer },
    );
    const deps = (now: Date): ReissueDeps => ({ store: db, registry: db, issuer: () => issuer, consumeNonce: (n, t) => nonces.consume(n, t), classicalCutoff: null, now: () => now });
    const upgrade = async (now: Date) => {
      const nonce = (await createChallenger(nonces)(now)).nonce;
      const s = await signReissue(a, { kind: "hybrid", publicKeys: oldK.publicKeys, sign: oldK.sign }, hybridSigner(), { nonce, issuerId: issuer.id, timestamp: now.getTime() });
      return handleReissue(JSON.stringify(s), deps(now));
    };
    return { db, a, upgrade };
  }

  it("the upgraded income slip replaces the old one in liveIncomeSlips and is later superseded normally", async () => {
    const { db, a, upgrade } = await incomeWorld();
    const r = await upgrade(new Date(NOW.getTime() + 60_000));
    expect(r.status).toBe(200);
    if (r.status !== 200) return;
    const live = await db.liveIncomeSlips("ravi");
    expect(live.map((x) => x.id)).toEqual([r.body.slip.id]);
    expect(live[0].coversThrough).toBe("2026-10");
    // Next month's slip: supersede_income revokes the upgraded one.
    const later = new Date(NOW.getTime() + 120_000);
    const [n] = await issueSlips(
      { holder: hybridSigner().publicKeys, now: later, workerRef: "ravi", slips: [{ type: "IncomeRecordFY", claims: { fy: "2026-27", coversThrough: "2026-11" }, ttlSeconds: 3600, coversThrough: "2026-11" }] },
      { store: db, issuer },
    );
    await db.supersedeIncome("ravi", n.id);
    expect((await db.liveIncomeSlips("ravi")).map((x) => x.id)).toEqual([n.id]);
    expect(db.rows.get(r.body.slip.id)!.superseded_by).toBe(n.id);
    expect(db.rows.get(a.id)!.superseded_by).toBe(r.body.slip.id);
  });

  it("a superseded income slip cannot be upgraded (no resurrection of an old month)", async () => {
    const { db, upgrade } = await incomeWorld();
    const [n] = await issueSlips(
      { holder: hybridSigner().publicKeys, now: new Date(NOW.getTime() + 1000), workerRef: "ravi", slips: [{ type: "IncomeRecordFY", claims: { fy: "2026-27", coversThrough: "2026-11" }, ttlSeconds: 3600, coversThrough: "2026-11" }] },
      { store: db, issuer },
    );
    await db.supersedeIncome("ravi", n.id);
    expect(await upgrade(new Date(NOW.getTime() + 2000))).toMatchObject({ status: 409, body: { reason: "already_upgraded" } });
  });

  // BUG (low, race): src/lib/reissue/handler.ts:183-186 stamps the upgraded slip's issued_at
  // with the upgrade time. If a newer income slip N is inserted (issue/refresh) and the upgrade
  // of the old month's slip A completes before supersede_income(N) runs, supersede_income skips
  // A' because A'.issued_at > N.issued_at (registry.ts:134 / SQL `issued_at <=` rule). Result:
  // two live income slips for one worker (old month A' and new month N), breaking "one income
  // slip per bank". Sequence simulated step by step below.
  it("regression (fixed in review): an upgrade interleaved with a new income issue leaves only one live income slip", async () => {
    const { db, upgrade } = await incomeWorld();
    const tN = new Date(NOW.getTime() + 1000);
    const [n] = await issueSlips(
      { holder: hybridSigner().publicKeys, now: tN, workerRef: "ravi", slips: [{ type: "IncomeRecordFY", claims: { fy: "2026-27", coversThrough: "2026-11" }, ttlSeconds: 3600, coversThrough: "2026-11" }] },
      { store: db, issuer },
    );
    // Upgrade of A lands between N's insert and N's supersede_income call.
    expect((await upgrade(new Date(NOW.getTime() + 2000))).status).toBe(200);
    await db.supersedeIncome("ravi", n.id);
    expect((await db.liveIncomeSlips("ravi")).map((x) => x.coversThrough)).toEqual(["2026-11"]);
  });
});

describe("wallet side: upgradeSlip validates the bank's answer", () => {
  function fakeBank(w: W, mutate: (out: Record<string, unknown>) => unknown, status = 200): FetchLike {
    return async (url, init) => {
      if (url === "/api/reissue/challenge") return Response.json(await createChallenger(w.nonces)(NOW));
      const r = await handleReissue(String(init?.body), w.deps());
      return Response.json(r.status === 200 ? mutate(structuredClone(r.body) as Record<string, unknown>) : r.body, { status: r.status === 200 ? status : r.status });
    };
  }
  const run = (w: W, f: FetchLike) => upgradeSlip(w.slips[0], w.oldKey(), w.wallet.holder, issuer.id, { fetch: f, now: () => NOW.getTime() });
  type Out = { slip: { body: SlipBody; seal: Slip["seal"] }; supersedes: string };

  it("rejects a slip bound to other keys, another type, or other _sd", async () => {
    const evil = hybridSigner().publicKeys;
    for (const m of [
      (o: Out) => ((o.slip.body.sub = evil), o),
      (o: Out) => ((o.slip.body.sub = { ...o.slip.body.sub, mldsa65: evil.mldsa65 }), o),
      (o: Out) => ((o.slip.body.type = "IdentityVerified"), o),
      (o: Out) => ((o.slip.body._sd = [...o.slip.body._sd, toB64u(new Uint8Array(32))]), o),
      (o: Out) => ((o.slip.body._sd = o.slip.body._sd.slice(1)), o),
      (o: Out) => ((o.slip.body._sd = 5 as never), o),
      (o: Out) => ({ ...o, slip: undefined }),
      (o: Out) => ({ ...o, supersedes: 7 }),
    ]) {
      const w = await world();
      await expect(run(w, fakeBank(w, m as never))).rejects.toThrow();
    }
  });

  it("a returned slip with a forged seal / legacy alg passes upgradeSlip but checkSlip (used by WalletApp before saving) refuses it", async () => {
    const w = await world();
    const r = await run(w, fakeBank(w, (o) => (((o as Out).slip.seal = { ed25519: (o as Out).slip.seal.ed25519 } as Slip["seal"]), o)));
    expect(checkSlip(r.slip, info, { holder: w.wallet.holder.publicKeys, now: NOW }).ok).toBe(false);
    const w2 = await world();
    const r2 = await run(w2, fakeBank(w2, (o) => (((o as Out).slip.body.alg = "Ed25519"), o)));
    expect(checkSlip(r2.slip, info, { holder: w2.wallet.holder.publicKeys, now: NOW }).ok).toBe(false);
  });

  it("refusals surface as UpgradeRefused with status and reason; challenge failures too", async () => {
    const w = await world();
    const down: FetchLike = async () => new Response("oops", { status: 503 });
    await expect(run(w, down)).rejects.toBeInstanceOf(UpgradeRefused);
    const w2 = await world();
    await w2.db.revokeSlip(w2.slips[0].id);
    await expect(run(w2, fakeBank(w2, (o) => o))).rejects.toMatchObject({ status: 409, reason: "revoked" });
    // A 200 that is not JSON is not mistaken for success.
    const w3 = await world();
    const html: FetchLike = async (url) => (url.endsWith("challenge") ? Response.json(await createChallenger(w3.nonces)(NOW)) : new Response("<html>", { status: 200 }));
    await expect(run(w3, html)).rejects.toThrow(/unexpected response/);
  });

  it("signReissue refuses a classical signer for a hybrid-bound slip and vice versa", async () => {
    const w = await world();
    const k = hybridSigner();
    const [hs] = await issueSlips({ holder: k.publicKeys, now: NOW, slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 3600 }] }, { store: w.db, issuer });
    await expect(signReissue(hs, { kind: "classical", publicKey: k.publicKeys.ed25519, sign: async () => "" }, hybridSigner(), { nonce: seed(), issuerId: issuer.id, timestamp: 0 })).rejects.toThrow();
    await expect(signReissue(w.slips[0], { kind: "hybrid", publicKeys: { ed25519: w.legacy.publicKey, mldsa65: k.publicKeys.mldsa65 }, sign: k.sign }, hybridSigner(), { nonce: seed(), issuerId: issuer.id, timestamp: 0 })).rejects.toThrow();
  });
});

describe("checkSlip legacy fields", () => {
  it("only legacy slips get the field; seal, issuer, stray half, binding, expiry, facts", async () => {
    const w = await world();
    const L = w.slips[0];
    const base = checkSlip(L, info, { legacyHolder: w.legacy.publicKey, now: NOW });
    expect(base.ok).toBe(false);
    expect(base.legacy).toEqual({ sealOk: true, boundToLegacyKey: true, ok: true });
    // Without the old key at hand it is not upgradable (ok false), though the seal verifies.
    expect(checkSlip(L, info, { now: NOW }).legacy).toEqual({ sealOk: true, boundToLegacyKey: undefined, ok: false });
    expect(checkSlip(L, info, { legacyHolder: edSigner().publicKey, now: NOW }).legacy).toMatchObject({ boundToLegacyKey: false, ok: false });
    expect(checkSlip(L, { ...info, issuer: "did:web:other" }, { now: NOW }).legacy).toMatchObject({ sealOk: false, ok: false });
    expect(checkSlip({ ...L, seal: { ...L.seal, mldsa65: toB64u(new Uint8Array(3309)) } }, info, { now: NOW }).legacy).toMatchObject({ sealOk: false });
    expect(checkSlip(L, info, { legacyHolder: w.legacy.publicKey, now: new Date(L.body.exp * 1000) }).legacy).toMatchObject({ sealOk: true, ok: false });
    expect(checkSlip({ ...L, disclosures: L.disclosures.slice(1) }, info, { legacyHolder: w.legacy.publicKey, now: NOW }).legacy).toMatchObject({ sealOk: true, ok: false });
    // A different issuer key (same id) does not verify.
    const other = loadIssuerKeys({ ...process.env, ISSUER_ED25519_SK: seed(), ISSUER_MLDSA65_SK: seed() });
    expect(checkSlip(L, { ...info, keys: other.publicKeys }, { now: NOW }).legacy).toMatchObject({ sealOk: false });
    // Hybrid slips: no legacy field at all.
    const k = hybridSigner();
    const [hs] = await issueSlips({ holder: k.publicKeys, now: NOW, slips: [{ type: "AgeOver18", claims: { ageOver18: true }, ttlSeconds: 3600 }] }, { store: w.db, issuer });
    expect("legacy" in checkSlip(hs, info, { now: NOW })).toBe(false);
  });
});

describe("data rules: no claim values server-side", () => {
  it("legacy and upgraded rows hold ids, keys, status and dates only", async () => {
    const w = await world();
    for (const s of w.slips) expect((await post(w, await sign(w, s))).status).toBe(200);
    const values = w.slips.flatMap((s) => s.disclosures.map((d) => decodeDisclosure(d))).map((d) => d[2]).filter((v): v is string => typeof v === "string" && v.length >= 6); // short values ("MH") occur by chance inside base64url keys
    expect(values.length).toBeGreaterThan(0);
    const allowed = ["id", "type", "holder_ed25519", "holder_mldsa65", "status_list", "status_index", "alg", "issued_at", "expires_at", "worker_ref", "covers_through", "superseded_by", "revoked_at"].sort();
    for (const row of w.db.rows.values()) {
      expect(Object.keys(row).sort()).toEqual(allowed);
      const text = JSON.stringify(row);
      for (const v of values) expect(text.includes(v)).toBe(false);
      expect(text).not.toMatch(/Ravi Kumar|4417/);
    }
    expect(legacySlipRow(w.slips[0], "ravi").holder_mldsa65).toBeNull();
  });
});

describe("routes: 415 / 413 / 400 / 429 ordering", () => {
  let w: W;
  const ip = () => `10.99.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
  beforeEach(async () => {
    w = await world();
    const { configureIssuerBackend } = await import("@/lib/slips/server");
    const { configureReissueBackend } = await import("@/lib/reissue/server");
    configureIssuerBackend({ store: w.db, registry: w.db, statusSource: w.db });
    configureReissueBackend(w.nonces);
  });
  const mk = (body: string, addr: string, headers: Record<string, string> = { "content-type": "application/json" }) =>
    new NextRequest("http://localhost/api/reissue", { method: "POST", headers: { ...headers, "x-forwarded-for": addr }, body });

  it("415 beats 413; 413 on an oversized JSON body; JSON with charset is accepted", async () => {
    const re = await import("@/app/api/reissue/route");
    const big = "x".repeat(40 * 1024);
    expect((await re.POST(mk(big, ip(), { "content-type": "text/plain" }))).status).toBe(415);
    expect((await re.POST(mk(big, ip(), {}))).status).toBe(415);
    expect((await re.POST(mk(big, ip()))).status).toBe(413);
    expect((await re.POST(mk("{}", ip(), { "content-type": "application/json; charset=utf-8" }))).status).toBe(400);
  });

  it("429 after 30 well-formed requests per address; malformed ones do not count; another address is unaffected", async () => {
    const re = await import("@/app/api/reissue/route");
    const a = ip();
    for (let i = 0; i < 40; i++) expect((await re.POST(mk("{}", a))).status).toBe(400);
    // Well-formed but refused (wrong issuer: cheap, no nonce, no DB writes).
    const s = await signReissue(w.slips[0], w.oldKey(), w.wallet.holder, { nonce: await w.nonce(new Date()), issuerId: "did:web:nobody", timestamp: Date.now() });
    const body = JSON.stringify(s);
    const codes: number[] = [];
    for (let i = 0; i < 31; i++) codes.push((await re.POST(mk(body, a))).status);
    expect(codes.slice(0, 30).every((c) => c === 400)).toBe(true);
    expect(codes[30]).toBe(429);
    expect((await re.POST(mk(body, ip()))).status).toBe(400);
  });

  it("challenge: 60 per address then 429; each challenge lands in the configured nonce store", async () => {
    const ch = await import("@/app/api/reissue/challenge/route");
    const a = ip();
    const get = (addr: string) => ch.GET(new NextRequest("http://localhost/api/reissue/challenge", { headers: { "x-forwarded-for": addr } }));
    const before = w.nonces.rows.size;
    for (let i = 0; i < 60; i++) {
      const r = await get(a);
      expect(r.status).toBe(200);
      const j = (await r.json()) as { nonce: string; expiresAt: number };
      expect(j.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(j.expiresAt - Date.now()).toBeLessThanOrEqual(NONCE_TTL_MS);
    }
    expect((await get(a)).status).toBe(429);
    expect((await get(ip())).status).toBe(200);
    expect(w.nonces.rows.size).toBe(before + 61);
  });

  it("route reads REISSUE_CLASSICAL_CUTOFF from env when configured: a past cutoff refuses legacy upgrades", async () => {
    const prev = process.env.REISSUE_CLASSICAL_CUTOFF;
    process.env.REISSUE_CLASSICAL_CUTOFF = "2020-01-01";
    try {
      const { configureReissueBackend } = await import("@/lib/reissue/server");
      configureReissueBackend(w.nonces);
      const re = await import("@/app/api/reissue/route");
      const s = await signReissue(w.slips[0], w.oldKey(), w.wallet.holder, { nonce: await w.nonce(new Date()), issuerId: issuer.id, timestamp: Date.now() });
      const r = await re.POST(mk(JSON.stringify(s), ip()));
      expect(r.status).toBe(403);
      expect(((await r.json()) as { reason: string }).reason).toBe("classical_cutoff");
    } finally {
      process.env.REISSUE_CLASSICAL_CUTOFF = prev;
    }
  });
});
