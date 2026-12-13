// Phase 7: upgrade without KYC (§7.7). Legacy one-seal slip bound to an Ed25519-only key ->
// POST /api/reissue -> double-sealed slip bound to the wallet's hybrid keys, old slip revoked.
import { describe, it, expect, beforeAll, beforeEach, vi } from "vitest";
import { NextRequest } from "next/server";
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalize } from "@/lib/crypto/canonical";
import { classicalVerify } from "@/lib/crypto/classical";
import { toB64u, utf8 } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridSign, hybridVerify, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { loadIssuerKeys, type IssuerKeys } from "@/lib/issuer/keys";
import { getWorker } from "@/lib/issuer/mock-workers";
import { buildPresentation, matchRequest, pickDisclosures } from "@/lib/presentation/build";
import { verifyPresentation } from "@/lib/presentation/verify";
import { signReissue, upgradeSlip, UpgradeRefused, type FetchLike, type NewKeySigner, type OldKeySigner } from "@/lib/reissue/build";
import { handleReissue, type ReissueDeps } from "@/lib/reissue/handler";
import { isClassicalSlip, reissueMessage, REISSUE_CONTEXT, type SignedReissueRequest } from "@/lib/reissue/message";
import { createChallenger, memoryNonceStore, NONCE_TTL_MS } from "@/lib/reissue/nonces";
import { classicalCutoff, classicalWindowOpen } from "@/lib/reissue/policy";
import { presentationMessage } from "@/lib/presentation/message";
import { checkSlip, type IssuerInfo } from "@/lib/slips/check";
import { slipIdFromBody } from "@/lib/slips/id";
import { issueSlips } from "@/lib/slips/issue";
import { handleLegacyIssue, LEGACY_AGE_SECONDS, type LegacyIssueDeps } from "@/lib/slips/legacy";
import { memoryIssuerStore, type MemoryIssuerStore } from "@/lib/slips/registry";
import { isRevoked as bitIsRevoked } from "@/lib/status-list/bitstring";
import { createStatusChecker, createStatusListPublisher, pgBitPosition } from "@/lib/status-list/publish";
import { HYBRID_ALG, type PresentationRequest, type Slip } from "@/lib/types/slip";
import { memoryKV, type KV } from "@/lib/wallet/storage";
import type { LegacySigner } from "@/lib/wallet/keys";
import { legacyHolder, listSlips, saveLegacySlips, saveSlips, setupWallet, type OpenWallet } from "@/lib/wallet/vault";

const seed = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));
const NOW = new Date("2026-12-14T10:00:00Z");
const CUTOFF = new Date("2028-01-01T00:00:00Z"); // = REISSUE_CLASSICAL_CUTOFF=2027-12-31
const RAVI = { workerId: "ravi" };

let issuer: IssuerKeys;
let info: IssuerInfo;

beforeAll(() => {
  process.env.ISSUER_ID = "did:web:issuer.qrypta.test";
  process.env.ISSUER_ED25519_SK = seed();
  process.env.ISSUER_MLDSA65_SK = seed();
  process.env.SESSION_SECRET = seed();
  process.env.REISSUE_CLASSICAL_CUTOFF = "2027-12-31";
  issuer = loadIssuerKeys(process.env);
  info = { issuer: issuer.id, alg: HYBRID_ALG, keys: issuer.publicKeys };
});

interface World {
  db: MemoryIssuerStore;
  nonces: ReturnType<typeof memoryNonceStore>;
  kv: KV;
  wallet: OpenWallet;
  legacy: LegacySigner;
  legacySlips: Slip[];
  notify: ReturnType<typeof vi.fn>;
  deps: (extra?: Partial<ReissueDeps>) => ReissueDeps;
  fetch: (extra?: Partial<ReissueDeps>) => FetchLike;
  oldKey: () => OldKeySigner;
}

const legacyDeps = (db: MemoryIssuerStore, extra: Partial<LegacyIssueDeps> = {}): LegacyIssueDeps => ({
  store: db,
  issuer: () => ({ id: issuer.id, sk: issuer.sk }),
  workerClaims: (id) => getWorker(id)?.claims,
  classicalCutoff: CUTOFF,
  now: () => NOW,
  ...extra,
});

async function world(): Promise<World> {
  const db = memoryIssuerStore();
  const nonces = memoryNonceStore();
  const kv = memoryKV();
  const wallet = await setupWallet(kv, "246810", { iterations: 1_000 });
  const legacy = (await legacyHolder(kv, wallet, { create: true }))!;
  const res = await handleLegacyIssue(
    JSON.stringify({ holder: { ed25519: legacy.publicKey }, types: ["AgeOver18", "DrivingLicenceValid"] }),
    legacyDeps(db),
    RAVI,
  );
  if (res.status !== 200) throw new Error(JSON.stringify(res.body));
  await saveLegacySlips(kv, wallet, legacy, res.body.slips);
  const notify = vi.fn();
  const deps = (extra: Partial<ReissueDeps> = {}): ReissueDeps => ({
    store: db,
    registry: db,
    issuer: () => issuer,
    consumeNonce: (n, now) => nonces.consume(n, now),
    classicalCutoff: CUTOFF,
    now: () => NOW,
    notify,
    ...extra,
  });
  const challenger = createChallenger(nonces);
  // In-process stand-in for the two routes, so the wallet code runs unchanged.
  const fetchFor =
    (extra: Partial<ReissueDeps> = {}): FetchLike =>
    async (url, init) => {
      if (url === "/api/reissue/challenge") return Response.json(await challenger(NOW));
      if (url === "/api/reissue") {
        const r = await handleReissue(String(init?.body), deps(extra));
        return Response.json(r.body, { status: r.status });
      }
      return new Response("not found", { status: 404 });
    };
  return {
    db,
    nonces,
    kv,
    wallet,
    legacy,
    legacySlips: res.body.slips,
    notify,
    deps,
    fetch: fetchFor,
    oldKey: () => ({ kind: "classical", ...legacy }),
  };
}

/** A signed request with a fresh nonce, ready to POST (or to tamper with). */
async function signed(w: World, slip: Slip = w.legacySlips[0], oldKey = w.oldKey(), newKey: NewKeySigner = w.wallet.holder, ts = NOW.getTime()) {
  const { nonce } = await createChallenger(w.nonces)(NOW);
  return signReissue(slip, oldKey, newKey, { nonce, issuerId: issuer.id, timestamp: ts });
}

const post = (w: World, body: SignedReissueRequest | string, extra?: Partial<ReissueDeps>) =>
  handleReissue(typeof body === "string" ? body : JSON.stringify(body), w.deps(extra));

const bitSet = (db: MemoryIssuerStore, index: number) => {
  // The memory store mirrors Postgres' LSB-first set_bit; read it back the same way.
  const pos = pgBitPosition(index);
  return (db.lists.get("1")!.bits[pos >> 3] & (1 << (pos & 7))) !== 0;
};

describe("classicalVerify (legacy only) and hybridVerify stays strict", () => {
  it("verifies an Ed25519-only signature; a legacy seal never passes hybridVerify", () => {
    const sk = ed25519.utils.randomSecretKey();
    const pk = toB64u(ed25519.getPublicKey(sk));
    const msg = utf8("legacy body");
    const sig = toB64u(ed25519.sign(msg, sk));
    expect(classicalVerify(msg, sig, pk)).toBe(true);
    expect(classicalVerify(utf8("other"), sig, pk)).toBe(false);
    const flipped = ed25519.sign(msg, sk);
    flipped[0] ^= 1;
    expect(classicalVerify(msg, toB64u(flipped), pk)).toBe(false);
    expect(classicalVerify(msg, undefined, pk)).toBe(false);
    expect(classicalVerify(msg, "%%%", pk)).toBe(false);
    expect(classicalVerify(msg, sig, "short")).toBe(false);
    expect(hybridVerify(msg, { ed25519: sig }, { ed25519: pk })).toBe(false);
  });
});

describe("REISSUE_CLASSICAL_CUTOFF", () => {
  it("date-only means through the end of that day (UTC); unset or junk = closed", () => {
    const c = classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: "2027-12-31" })!;
    expect(c.toISOString()).toBe("2028-01-01T00:00:00.000Z");
    expect(classicalWindowOpen(c, new Date("2027-12-31T23:59:59Z"))).toBe(true);
    expect(classicalWindowOpen(c, new Date("2028-01-01T00:00:00Z"))).toBe(false);
    expect(classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: "2027-06-30T12:00:00+05:30" })!.toISOString()).toBe("2027-06-30T06:30:00.000Z");
    for (const v of [undefined, "", "soon", "2027-02-31", "31/12/2027", "1700000000"]) {
      const cut = classicalCutoff({ REISSUE_CLASSICAL_CUTOFF: v });
      expect(cut).toBeNull();
      expect(classicalWindowOpen(cut, NOW)).toBe(false);
    }
  });
});

describe("legacy seed slips", () => {
  it("are one-seal, bound to the Ed25519-only key, backdated, and refused by verifiers", async () => {
    const w = await world();
    const s = w.legacySlips[0];
    expect(s.body.alg).toBe("Ed25519");
    expect(s.body.sub).toEqual({ ed25519: w.legacy.publicKey });
    expect(s.seal.mldsa65).toBeUndefined();
    expect(s.body.iat).toBe(Math.floor(NOW.getTime() / 1000) - LEGACY_AGE_SECONDS);
    expect(isClassicalSlip(s.body)).toBe(true);
    const c = checkSlip(s, info, { holder: w.wallet.holder.publicKeys, legacyHolder: w.legacy.publicKey, now: NOW });
    expect(c.ok).toBe(false);
    expect(c.sealsOk).toBe(false);
    expect(c.legacy).toEqual({ sealOk: true, boundToLegacyKey: true, ok: true });
    const row = w.db.rows.get(s.id)!;
    expect(row).toMatchObject({ alg: "Ed25519", holder_mldsa65: null, worker_ref: "ravi", covers_through: null });
    // The wallet never offers it to a verifier: it is not bound to the hybrid keys.
    const m = matchRequest([{ type: "AgeOver18", claims: ["ageOver18"] }], await listSlips(w.kv, w.wallet), w.wallet.holder.publicKeys, NOW);
    expect(m[0].slip).toBeNull();
  });

  it("legacy issue: login, Ed25519-only holder, KYC types only, window open", async () => {
    const db = memoryIssuerStore();
    const pk = toB64u(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));
    const body = (o: unknown) => JSON.stringify(o);
    expect((await handleLegacyIssue(body({ holder: { ed25519: pk }, types: ["AgeOver18"] }), legacyDeps(db), null)).status).toBe(401);
    // A hybrid key is refused: 413 for its size (2.6 KB ML-DSA key), 400 for the extra field.
    const hybrid = publicKeysToB64u(generateHybridKeys().pk);
    expect((await handleLegacyIssue(body({ holder: hybrid, types: ["AgeOver18"] }), legacyDeps(db), RAVI)).status).toBe(413);
    expect((await handleLegacyIssue(body({ holder: { ed25519: pk, mldsa65: "AAAA" }, types: ["AgeOver18"] }), legacyDeps(db), RAVI)).status).toBe(400);
    expect((await handleLegacyIssue(body({ holder: { ed25519: pk }, types: ["IncomeRecordFY"] }), legacyDeps(db), RAVI)).status).toBe(400);
    expect((await handleLegacyIssue(body({ holder: { ed25519: pk }, types: ["AgeOver18", "AgeOver18"] }), legacyDeps(db), RAVI)).status).toBe(400);
    expect((await handleLegacyIssue(body({ holder: { ed25519: pk }, types: ["AgeOver18"], workerId: "x" }), legacyDeps(db), RAVI)).status).toBe(400);
    expect((await handleLegacyIssue(body({ holder: { ed25519: "A".repeat(43) }, types: ["AgeOver18"] }), legacyDeps(db), RAVI)).status).toBe(400);
    const closed = await handleLegacyIssue(body({ holder: { ed25519: pk }, types: ["AgeOver18"] }), legacyDeps(db, { classicalCutoff: new Date("2026-01-01") }), RAVI);
    expect(closed.status).toBe(403);
    expect((await handleLegacyIssue(body({ holder: { ed25519: pk }, types: ["AgeOver18"] }), legacyDeps(db), { workerId: "nobody" })).status).toBe(404);
    expect(db.rows.size).toBe(0);
  });
});

describe("upgrade without KYC: happy path", () => {
  it("re-seals the same facts under both seals, binds the new keys, revokes the old slip", async () => {
    const w = await world();
    const old = w.legacySlips[0];
    const r = await upgradeSlip(old, w.oldKey(), w.wallet.holder, issuer.id, { fetch: w.fetch(), now: () => NOW.getTime() });

    // After: two seals, new hybrid holder keys, same type, same _sd, same exp, new status index.
    const { body, seal } = r.slip;
    expect(body.alg).toBe(HYBRID_ALG);
    expect(body.sub).toEqual(w.wallet.holder.publicKeys);
    expect(body.type).toBe(old.body.type);
    expect(body._sd).toEqual([...old.body._sd].sort());
    expect(body.exp).toBe(old.body.exp);
    expect(body.iat).toBe(Math.floor(NOW.getTime() / 1000));
    expect(body.status.index).not.toBe(old.body.status.index);
    expect(hybridVerify(utf8(canonicalize(body)), seal, issuer.publicKeys)).toBe(true);
    expect(r.slip.id).toBe(slipIdFromBody(body));
    expect(r.supersedes).toBe(old.id);
    expect(checkSlip(r.slip, info, { holder: w.wallet.holder.publicKeys, now: NOW }).ok).toBe(true);

    // Old slip: revoked, status bit set, superseded_by = the new slip. New row keeps the worker.
    const oldRow = w.db.rows.get(old.id)!;
    expect(oldRow.superseded_by).toBe(r.slip.id);
    expect(oldRow.revoked_at).not.toBeNull();
    expect(bitSet(w.db, old.body.status.index)).toBe(true);
    expect(bitSet(w.db, body.status.index)).toBe(false);
    expect(w.db.rows.get(r.slip.id)).toMatchObject({ alg: HYBRID_ALG, worker_ref: "ravi", holder_mldsa65: w.wallet.holder.publicKeys.mldsa65 });

    // Notice to the worker (mock SMS), naming the worker id only.
    expect(w.notify).toHaveBeenCalledTimes(1);
    expect(w.notify.mock.calls[0][0]).toBe("ravi");
    expect(r.notice).toMatch(/upgraded/);

    // The wallet keeps it (its own disclosures still fit) and a verifier accepts it.
    expect(await saveSlips(w.kv, w.wallet, [r.slip])).toBe(1);
    const req: PresentationRequest = {
      v: 1,
      sessionId: "s".repeat(22),
      nonce: seed(),
      verifierId: "swiftdrop-delivery",
      verifierName: "SwiftDrop",
      verifierCategory: "delivery",
      required: [{ type: "AgeOver18", claims: ["ageOver18"] }],
      expiresAt: NOW.getTime() + 60_000,
    };
    const m = matchRequest(req.required, await listSlips(w.kv, w.wallet), w.wallet.holder.publicKeys, NOW);
    expect(m[0].slip?.id).toBe(r.slip.id);
    const p = await buildPresentation(req, [{ slip: m[0].slip!, disclosures: pickDisclosures(m[0].slip!, ["ageOver18"]) }], w.wallet.holder);
    const pub = createStatusListPublisher(w.db, { ttlMs: 0 });
    const ctx = { sessionId: req.sessionId, nonce: req.nonce, verifierId: req.verifierId, required: req.required, issuer: info, now: NOW, isRevoked: createStatusChecker((id) => pub.get(id)) };
    const v = await verifyPresentation(p, ctx);
    expect(v.result).toBe("valid");
    expect(v.claims).toEqual({ AgeOver18: { ageOver18: true } });

    // The old one-seal slip is refused by the verifier (its seal fails before anything else).
    const legacyP = { ...p, slips: [{ body: old.body, seal: old.seal, disclosures: pickDisclosures(old, ["ageOver18"]) }] };
    expect((await verifyPresentation(legacyP, ctx)).result).toBe("failed_seal");
  });

  it("an income slip keeps its covers_through; hybrid-key slips need both old signatures", async () => {
    const db = memoryIssuerStore();
    const oldKeys = generateHybridKeys();
    const oldPk = publicKeysToB64u(oldKeys.pk) as Required<ReturnType<typeof publicKeysToB64u>>;
    const [slip] = await issueSlips(
      {
        holder: oldPk,
        now: NOW,
        workerRef: "ravi",
        slips: [{ type: "IncomeRecordFY", claims: { fy: "2026-27", coversThrough: "2026-11" }, ttlSeconds: 3600, coversThrough: "2026-11" }],
      },
      { store: db, issuer },
    );
    expect(isClassicalSlip(slip.body)).toBe(false);
    const nonces = memoryNonceStore();
    const deps: ReissueDeps = { store: db, registry: db, issuer: () => issuer, consumeNonce: (n, t) => nonces.consume(n, t), classicalCutoff: null, now: () => NOW };
    const newKeys = generateHybridKeys();
    const newSigner: NewKeySigner = { publicKeys: publicKeysToB64u(newKeys.pk) as typeof oldPk, sign: async (m) => hybridSign(m, newKeys.sk) };
    const oldSigner: OldKeySigner = { kind: "hybrid", publicKeys: oldPk, sign: async (m) => hybridSign(m, oldKeys.sk) };
    const sign = async () => signReissue(slip, oldSigner, newSigner, { nonce: (await createChallenger(nonces)(NOW)).nonce, issuerId: issuer.id, timestamp: NOW.getTime() });

    // Only the Ed25519 half of the old hybrid key: refused (both halves required).
    const half = await sign();
    const r1 = await handleReissue(JSON.stringify({ ...half, sigOld: { ed25519: half.sigOld.ed25519 } }), deps);
    expect(r1).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });

    // A hybrid-bound, double-sealed slip is not "classical", so a closed window does not block it.
    const r2 = await handleReissue(JSON.stringify(await sign()), deps);
    expect(r2.status).toBe(200);
    if (r2.status !== 200) return;
    expect(db.rows.get(r2.body.slip.id)!.covers_through).toBe("2026-11");
    expect(db.rows.get(slip.id)!.superseded_by).toBe(r2.body.slip.id);
  });
});

describe("upgrade without KYC: refusals (build-phases tests)", () => {
  it("swapping in different new keys fails at the old key's signature; slip untouched", async () => {
    const w = await world();
    const s = await signed(w);
    const evil = generateHybridKeys();
    const request = { ...s.request, newHolderKeys: publicKeysToB64u(evil.pk) as typeof s.request.newHolderKeys };
    // The attacker even proves possession of their own keys: still refused.
    const r = await post(w, { ...s, request, sigNew: hybridSign(reissueMessage(request), evil.sk) });
    expect(r).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });
    expect(w.db.rows.get(w.legacySlips[0].id)).toMatchObject({ superseded_by: null, revoked_at: null });
    expect(w.db.rows.size).toBe(2);

    // Same through the wallet's demo button path.
    await expect(
      upgradeSlip(w.legacySlips[0], w.oldKey(), w.wallet.holder, issuer.id, {
        fetch: w.fetch(),
        now: () => NOW.getTime(),
        tamper: (x) => {
          const k = generateHybridKeys();
          const req = { ...x.request, newHolderKeys: publicKeysToB64u(k.pk) as typeof x.request.newHolderKeys };
          return { ...x, request: req, sigNew: hybridSign(reissueMessage(req), k.sk) };
        },
      }),
    ).rejects.toMatchObject({ status: 403, reason: "bad_old_signature" });
  });

  it("a second upgrade of the same slip fails", async () => {
    const w = await world();
    expect((await post(w, await signed(w))).status).toBe(200);
    const again = await post(w, await signed(w));
    expect(again).toMatchObject({ status: 409, body: { reason: "already_upgraded" } });
    // ...even to other keys the same old key signs for.
    const k = generateHybridKeys();
    const other: NewKeySigner = { publicKeys: publicKeysToB64u(k.pk) as Required<ReturnType<typeof publicKeysToB64u>>, sign: async (m) => hybridSign(m, k.sk) };
    expect((await post(w, await signed(w, undefined, undefined, other))).status).toBe(409);
    expect([...w.db.rows.values()].filter((r) => r.alg === HYBRID_ALG)).toHaveLength(1);
  });

  it("a reused nonce fails, and so do unknown and expired nonces", async () => {
    const w = await world();
    const s = await signed(w, w.legacySlips[0]);
    expect((await post(w, s)).status).toBe(200);
    // Reuse the nonce for the OTHER (still upgradable) slip, correctly signed: refused.
    const reuse = await signReissue(w.legacySlips[1], w.oldKey(), w.wallet.holder, { nonce: s.request.nonce, issuerId: issuer.id, timestamp: NOW.getTime() });
    expect(await post(w, reuse)).toMatchObject({ status: 409, body: { reason: "bad_nonce" } });
    const unknown = await signReissue(w.legacySlips[1], w.oldKey(), w.wallet.holder, { nonce: seed(), issuerId: issuer.id, timestamp: NOW.getTime() });
    expect(await post(w, unknown)).toMatchObject({ status: 409, body: { reason: "bad_nonce" } });
    const later = new Date(NOW.getTime() + NONCE_TTL_MS + 1);
    const fresh = await signed(w, w.legacySlips[1], undefined, undefined, later.getTime()); // nonce from NOW, sent after it expired
    expect(await post(w, fresh, { now: () => later })).toMatchObject({ status: 409, body: { reason: "bad_nonce" } });
    expect(w.db.rows.get(w.legacySlips[1].id)!.superseded_by).toBeNull();
  });

  it("new keys must both sign (possession), and must be new", async () => {
    const w = await world();
    const s = await signed(w);
    expect(await post(w, { ...s, sigNew: { ed25519: s.sigNew.ed25519 } })).toMatchObject({ status: 403, body: { reason: "bad_new_signature" } });
    const s2 = await signed(w);
    const other = generateHybridKeys();
    expect(await post(w, { ...s2, sigNew: hybridSign(reissueMessage(s2.request), other.sk) })).toMatchObject({ status: 403, body: { reason: "bad_new_signature" } });
    // The legacy key as "new" Ed25519 half.
    const s3 = await signed(w);
    const same = { ...s3, request: { ...s3.request, newHolderKeys: { ...s3.request.newHolderKeys, ed25519: w.legacy.publicKey } } };
    expect(await post(w, same)).toMatchObject({ status: 400, body: { reason: "same_keys" } });
  });

  it("a classical old key may not add an ML-DSA half to sigOld, nor the legacy seal one", async () => {
    const w = await world();
    const s = await signed(w);
    expect(await post(w, { ...s, sigOld: { ...s.sigOld, mldsa65: s.sigNew.mldsa65 } })).toMatchObject({ status: 403, body: { reason: "bad_old_signature" } });
    const s2 = await signed(w);
    const stray = { ...s2, request: { ...s2.request, oldSlip: { ...s2.request.oldSlip, seal: { ...s2.request.oldSlip.seal, mldsa65: s2.sigNew.mldsa65 } } } };
    expect(await post(w, stray)).toMatchObject({ status: 400, body: { reason: "bad_seal" } });
  });

  it("refuses a forged or tampered old slip, another issuer, and a stale timestamp", async () => {
    const w = await world();
    const s = await signed(w);
    // One changed fact hash: the bank's old seal no longer verifies.
    const body = { ...s.request.oldSlip.body, _sd: [...s.request.oldSlip.body._sd.slice(1), toB64u(new Uint8Array(32))] };
    expect(await post(w, { ...s, request: { ...s.request, oldSlip: { ...s.request.oldSlip, body } } })).toMatchObject({ status: 400, body: { reason: "bad_seal" } });
    // A slip "sealed" by someone else's Ed25519 key, bound to the attacker's own key.
    const evilSk = ed25519.utils.randomSecretKey();
    const forgedBody = { ...w.legacySlips[0].body, sub: { ed25519: toB64u(ed25519.getPublicKey(evilSk)) } };
    const forged = { body: forgedBody, seal: { ed25519: toB64u(ed25519.sign(utf8(canonicalize(forgedBody)), evilSk)) }, disclosures: [], id: "" };
    const evilOld: OldKeySigner = { kind: "classical", publicKey: forgedBody.sub.ed25519, sign: async (m) => toB64u(ed25519.sign(m, evilSk)) };
    expect(await post(w, await signed(w, forged, evilOld))).toMatchObject({ status: 400, body: { reason: "bad_seal" } });
    expect(await post(w, { ...s, request: { ...s.request, issuerId: "did:web:other" } })).toMatchObject({ status: 400, body: { reason: "wrong_issuer" } });
    const stale = await signed(w, undefined, undefined, undefined, NOW.getTime() - 6 * 60_000);
    expect(await post(w, stale)).toMatchObject({ status: 400, body: { reason: "stale" } });
  });

  it("refuses unknown, revoked and expired slips", async () => {
    const w = await world();
    // A validly sealed legacy slip the bank has no row for.
    w.db.rows.delete(w.legacySlips[0].id);
    expect(await post(w, await signed(w))).toMatchObject({ status: 404, body: { reason: "unknown_slip" } });
    await w.db.revokeSlip(w.legacySlips[1].id);
    expect(await post(w, await signed(w, w.legacySlips[1]))).toMatchObject({ status: 409, body: { reason: "revoked" } });
    const w2 = await world();
    const after = new Date(w2.legacySlips[0].body.exp * 1000 + 1000);
    const s = await signReissue(w2.legacySlips[0], w2.oldKey(), w2.wallet.holder, { nonce: (await createChallenger(w2.nonces)(after)).nonce, issuerId: issuer.id, timestamp: after.getTime() });
    expect(await post(w2, s, { now: () => after, classicalCutoff: new Date("2099-01-01") })).toMatchObject({ status: 409, body: { reason: "expired" } });
  });

  it("after REISSUE_CLASSICAL_CUTOFF (or with none set) classical upgrades are refused", async () => {
    const w = await world();
    const s = await signed(w);
    expect(await post(w, s, { now: () => CUTOFF })).toMatchObject({ status: 403, body: { reason: "classical_cutoff" } });
    expect(await post(w, s, { classicalCutoff: null })).toMatchObject({ status: 403, body: { reason: "classical_cutoff" } });
    // The refusal did not use up the nonce or touch the slip: still upgradable in the window.
    expect((await post(w, s)).status).toBe(200);
  });

  it("strict parsing: unknown fields, bad keys, junk; size cap", async () => {
    const w = await world();
    const s = await signed(w);
    const raw = JSON.parse(JSON.stringify(s));
    for (const bad of [
      { ...raw, extra: 1 },
      { ...raw, request: { ...raw.request, workerId: "ravi" } },
      { ...raw, request: { ...raw.request, newHolderKeys: { ed25519: raw.request.newHolderKeys.ed25519 } } },
      { ...raw, request: { ...raw.request, newHolderKeys: { ...raw.request.newHolderKeys, mldsa65: "AAAA" } } },
      { ...raw, request: { ...raw.request, nonce: "short" } },
      { ...raw, request: { ...raw.request, timestamp: "now" } },
      { ...raw, request: { ...raw.request, oldSlip: { ...raw.request.oldSlip, disclosures: [] } } },
      { ...raw, sigOld: "x" },
      [],
    ]) {
      expect((await post(w, JSON.stringify(bad))).status).toBe(400);
    }
    expect((await post(w, "{not json")).status).toBe(400);
    expect((await post(w, "x".repeat(40 * 1024))).status).toBe(413);
    expect((await post(w, s, { allow: () => false })).status).toBe(429);
  });

  it("two concurrent upgrades of one slip: exactly one wins, the loser's slip is withdrawn", async () => {
    const w = await world();
    const k = generateHybridKeys();
    const other: NewKeySigner = { publicKeys: publicKeysToB64u(k.pk) as Required<ReturnType<typeof publicKeysToB64u>>, sign: async (m) => hybridSign(m, k.sk) };
    const [a, b] = await Promise.all([post(w, await signed(w)), post(w, await signed(w, undefined, undefined, other))]);
    expect([a.status, b.status].sort()).toEqual([200, 409]);
    const live = [...w.db.rows.values()].filter((r) => r.alg === HYBRID_ALG && r.revoked_at === null);
    expect(live).toHaveLength(1);
    expect(w.db.rows.get(w.legacySlips[0].id)!.superseded_by).toBe(live[0].id);
  });

  it("the signed bytes are domain-separated from presentations", async () => {
    const w = await world();
    const s = await signed(w);
    const msg = new TextDecoder().decode(reissueMessage(s.request));
    expect(JSON.parse(msg).ctx).toBe(REISSUE_CONTEXT);
    const pres = presentationMessage({ sessionId: "s", nonce: s.request.nonce, verifierId: issuer.id, slips: [{ body: s.request.oldSlip.body, disclosures: [] }] });
    expect(new TextDecoder().decode(pres)).not.toBe(msg);
  });
});

describe("nonce store", () => {
  it("consumes once; expired never", async () => {
    const n = memoryNonceStore();
    const { nonce, expiresAt } = await createChallenger(n)(NOW);
    expect(expiresAt).toBe(NOW.getTime() + NONCE_TTL_MS);
    const results = await Promise.all([n.consume(nonce, NOW), n.consume(nonce, NOW)]);
    expect(results.sort()).toEqual([false, true]);
    const e = await createChallenger(n)(NOW);
    expect(await n.consume(e.nonce, new Date(e.expiresAt))).toBe(false);
  });
});

describe("routes", () => {
  let w: World;
  beforeEach(async () => {
    w = await world();
    const { configureIssuerBackend } = await import("@/lib/slips/server");
    const { configureReissueBackend } = await import("@/lib/reissue/server");
    configureIssuerBackend({ store: w.db, registry: w.db, statusSource: w.db });
    configureReissueBackend(w.nonces);
  });

  it("GET challenge then POST /api/reissue upgrades; 415 without JSON", async () => {
    const ch = await import("@/app/api/reissue/challenge/route");
    const re = await import("@/app/api/reissue/route");
    const res = await ch.GET(new NextRequest("http://localhost/api/reissue/challenge", { headers: { "x-forwarded-for": "10.7.0.1" } }));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const { nonce } = (await res.json()) as { nonce: string };
    const now = Date.now();
    const s = await signReissue(w.legacySlips[0], w.oldKey(), w.wallet.holder, { nonce, issuerId: issuer.id, timestamp: now });
    const mk = (body: string, ct = "application/json") =>
      new NextRequest("http://localhost/api/reissue", { method: "POST", headers: { "content-type": ct, "x-forwarded-for": "10.7.0.1" }, body });
    expect((await re.POST(mk(JSON.stringify(s), "text/plain"))).status).toBe(415);
    const ok = await re.POST(mk(JSON.stringify(s)));
    expect(ok.status).toBe(200);
    const out = await ok.json();
    expect(out.slip.body.alg).toBe(HYBRID_ALG);
    expect(out.supersedes).toBe(w.legacySlips[0].id);
    // Published status list (what verifiers download) shows the old slip revoked at once.
    const { issuerGlobals } = await import("@/lib/slips/server");
    const list = await issuerGlobals().publisher.get("1");
    const { decompress } = await import("@/lib/status-list/bitstring");
    expect(bitIsRevoked(await decompress(list!.encodedList), w.legacySlips[0].body.status.index)).toBe(true);
    // Replaying the exact request: refused (slip already upgraded).
    expect((await re.POST(mk(JSON.stringify(s)))).status).toBe(409);
  });

  it("legacy issue route needs a bank session", async () => {
    const lg = await import("@/app/api/issue/legacy/route");
    const res = await lg.POST(new NextRequest("http://localhost/api/issue/legacy", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }));
    expect(res.status).toBe(401);
  });

  it("a wallet with no legacy key reports none; legacy slips refuse another key", async () => {
    const kv = memoryKV();
    const fresh = await setupWallet(kv, "246810", { iterations: 1_000 });
    expect(await legacyHolder(kv, fresh)).toBeNull();
    const mine = (await legacyHolder(kv, fresh, { create: true }))!;
    await expect(saveLegacySlips(kv, fresh, mine, w.legacySlips)).rejects.toThrow(/old key/);
    await expect(saveSlips(kv, fresh, w.legacySlips)).rejects.toThrow(/not bound/);
    // The upgrade refuses to sign for a slip bound to another old key.
    await expect(signReissue(w.legacySlips[0], { kind: "classical", ...mine }, fresh.holder, { nonce: seed(), issuerId: issuer.id, timestamp: 0 })).rejects.toThrow(/not bound/);
    // UpgradeRefused carries status and reason for the UI.
    expect(new UpgradeRefused(403, "bad_old_signature", "x")).toMatchObject({ status: 403, reason: "bad_old_signature" });
  });
});
