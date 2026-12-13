import { describe, it, expect, beforeAll } from "vitest";
import { canonicalize } from "@/lib/crypto/canonical";
import { fromB64u, toB64u } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridSign, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { encodeDisclosure, decodeDisclosure, makeDisclosure } from "@/lib/sd/disclosure";
import { issueSlips, type SlipStore } from "@/lib/slips/issue";
import type { IssuerInfo } from "@/lib/slips/check";
import { HYBRID_ALG, type Presentation, type PresentationRequest, type RequestedSlip, type Slip } from "@/lib/types/slip";
import { memoryKV } from "@/lib/wallet/storage";
import { listSlips, saveSlips, setupWallet, type OpenWallet } from "@/lib/wallet/vault";
import { getWorker } from "@/lib/issuer/mock-workers";
import { buildPresentation, matchRequest, parseRequestUrl, pickDisclosures } from "@/lib/presentation/build";
import { PRESENTATION_CONTEXT, presentationMessage } from "@/lib/presentation/message";
import { parsePresentation, parsePresentationRequest, parseRequired } from "@/lib/presentation/request";
import { createSessionStore, type SessionStore } from "@/lib/presentation/session-store";
import {
  handleCreateSession,
  handleGetRequest,
  handlePollSession,
  handlePresent,
  type CreatedSession,
  type PollBody,
  type SessionDeps,
} from "@/lib/presentation/session-handler";
import { getVerifier } from "@/lib/presentation/verifiers";
import { verifyPresentation, type VerifyContext } from "@/lib/presentation/verify";

const IT = 1_000; // low PBKDF2 count for speed
const ISS = "did:web:issuer.qrypta.local";
const issuer = generateHybridKeys();
const issuerInfo: IssuerInfo = { issuer: ISS, alg: HYBRID_ALG, keys: publicKeysToB64u(issuer.pk) as IssuerInfo["keys"] };
const ravi = getWorker("ravi")!.claims;
const DELIVERY: RequestedSlip[] = [
  { type: "AgeOver18", claims: ["ageOver18"] },
  { type: "DrivingLicenceValid", claims: ["licenceValid"] },
];
const T0 = Date.parse("2026-12-13T10:00:00Z");

let statusNext = 0;
const store: SlipStore = {
  allocateStatusIndexes: async (n) => Array.from({ length: n }, () => ({ list: "1", index: statusNext++ })),
  insertSlips: async () => {},
};

async function issueTo(
  holder: Required<{ ed25519: string; mldsa65: string }>,
  opts: { now?: Date; ttl?: number; sk?: typeof issuer.sk; iss?: string } = {},
): Promise<Slip[]> {
  return issueSlips(
    {
      holder,
      now: opts.now ?? new Date(T0),
      slips: (["AgeOver18", "DrivingLicenceValid", "IdentityVerified"] as const).map((type) => ({ type, claims: ravi[type], ttlSeconds: opts.ttl ?? 365 * 24 * 3600 })),
    },
    { store, issuer: { id: opts.iss ?? ISS, sk: opts.sk ?? issuer.sk } },
  );
}

/** A wallet (memoryKV, real WebCrypto + ML-DSA holder keys) holding freshly issued slips. */
async function walletWithSlips(opts: Parameters<typeof issueTo>[1] = {}): Promise<{ w: OpenWallet; slips: Slip[] }> {
  const kv = memoryKV();
  const w = await setupWallet(kv, "246810", { iterations: IT });
  await saveSlips(kv, w, await issueTo(w.holder.publicKeys, opts));
  return { w, slips: await listSlips(kv, w) };
}

let A: { w: OpenWallet; slips: Slip[] };
let B: { w: OpenWallet; slips: Slip[] };
beforeAll(async () => {
  A = await walletWithSlips();
  B = await walletWithSlips();
});

function harness(over: Partial<SessionDeps> = {}) {
  let t = T0;
  const sessions: SessionStore = createSessionStore({ now: () => t });
  const deps: SessionDeps = { store: sessions, issuer: () => issuerInfo, now: () => new Date(t), ...over };
  const create = (verifierId = "swiftdrop-delivery", required: RequestedSlip[] = DELIVERY) => {
    const r = handleCreateSession(JSON.stringify({ verifierId, required }), deps);
    expect(r.status).toBe(201);
    return r.body as CreatedSession;
  };
  const request = (id: string) => {
    const r = handleGetRequest(id, deps);
    expect(r.status).toBe(200);
    return r.body as PresentationRequest;
  };
  const present = async (id: string, p: unknown) => handlePresent(id, typeof p === "string" ? p : JSON.stringify(p), deps);
  const poll = (s: CreatedSession) => handlePollSession(s.sessionId, s.pollToken, deps);
  return { deps, sessions, create, request, present, poll, advance: (ms: number) => (t += ms) };
}

/** Wallet side: build a presentation answering `req` with exactly the requested facts. */
async function answer(req: PresentationRequest, who = A, required = req.required): Promise<Presentation> {
  const matches = matchRequest(required, who.slips, who.w.holder.publicKeys, new Date(T0));
  return buildPresentation(
    req,
    matches.map((m) => ({ slip: m.slip!, disclosures: pickDisclosures(m.slip!, m.requested.claims) })),
    who.w.holder,
  );
}

const ctxFor = (req: PresentationRequest, over: Partial<VerifyContext> = {}): VerifyContext => ({
  sessionId: req.sessionId,
  nonce: req.nonce,
  verifierId: req.verifierId,
  required: req.required,
  issuer: issuerInfo,
  now: new Date(T0),
  ...over,
});

const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v));
const flip = (b64u: string, at = 5) => {
  const b = fromB64u(b64u);
  b[at] ^= 1;
  return toB64u(b);
};

describe("happy path: create session → GET request → build → POST → poll", () => {
  it("verifies and the verifier sees only the two requested facts", async () => {
    const h = harness();
    const s = h.create();
    expect(s.path).toBe(`/v/${s.sessionId}`);
    expect(h.poll(s).body).toMatchObject({ status: "pending" });

    const req = h.request(s.sessionId);
    expect(parsePresentationRequest(clone(req), s.sessionId).ok).toBe(true);
    expect(req.verifierCategory).toBe("delivery");
    const p = await answer(req);
    // Exactly one disclosure per slip went out, although each slip holds more.
    expect(p.slips.map((x) => x.disclosures.length)).toEqual([1, 1]);

    const r = await h.present(s.sessionId, p);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ result: "valid" });

    const polled = h.poll(s).body as PollBody;
    expect(polled.status).toBe("done");
    if (polled.status !== "done") throw new Error();
    expect(polled.outcome.result).toBe("valid");
    expect(polled.outcome.claims).toEqual({ AgeOver18: { ageOver18: true }, DrivingLicenceValid: { licenceValid: true } });
    expect(JSON.stringify(polled.outcome)).not.toMatch(/MCWG|vehicleClass|2034|Ravi/);
    expect(polled.outcome.checks.map((c) => [c.id, c.ok])).toEqual([
      ["issuer_seals", true],
      ["disclosures", true],
      ["expiry", true],
      ["holder_proof", true],
      ["status", null], // phase 5: not checked, never faked as passed
    ]);
  });

  it("a presentation is ~20 KB for two slips (far beyond any QR) and under the body cap", async () => {
    const h = harness();
    const req = h.request(h.create().sessionId);
    const size = JSON.stringify(await answer(req)).length;
    expect(size).toBeGreaterThan(15_000);
    expect(size).toBeLessThan(64 * 1024);
  });
});

describe("nonce, verifier and session binding", () => {
  it("a presentation replayed into a new session (old nonce) fails", async () => {
    const h = harness();
    const s1 = h.create();
    const p = await answer(h.request(s1.sessionId));
    expect((await h.present(s1.sessionId, p)).body).toMatchObject({ result: "valid" });

    const s2 = h.create();
    const r = await h.present(s2.sessionId, p);
    expect(r.body).toMatchObject({ result: "bad_holder_proof" });
  });

  it("rewriting the echoed fields to the new session does not help: the signature covers the old ones", async () => {
    const h = harness();
    const old = await answer(h.request(h.create().sessionId));
    const s2 = h.create();
    const req2 = h.request(s2.sessionId);
    const forged = { ...old, sessionId: req2.sessionId, nonce: req2.nonce };
    expect((await h.present(s2.sessionId, forged)).body).toMatchObject({ result: "bad_holder_proof" });
  });

  it("a presentation made for a different verifier fails", async () => {
    const h = harness();
    const req = h.request(h.create().sessionId);
    const forOther = await answer({ ...req, verifierId: "cityride-rides" });
    expect(await verifyPresentation(forOther, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
    // ...and with the echoed verifierId set back, the signature still does not match.
    expect(await verifyPresentation({ ...forOther, verifierId: req.verifierId }, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
  });

  it("a presentation signed for another session id fails", async () => {
    const h = harness();
    const req = h.request(h.create().sessionId);
    const p = await answer({ ...req, sessionId: "AAAAAAAAAAAAAAAAAAAAAA" });
    expect(await verifyPresentation({ ...p, sessionId: req.sessionId }, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
  });

  it("the holder message is domain-separated and binds slip ids and disclosure hashes", () => {
    const slip = A.slips[0];
    const base = { sessionId: "s", nonce: "n", verifierId: "v", slips: [{ body: slip.body, disclosures: slip.disclosures.slice(0, 1) }] };
    const msg = new TextDecoder().decode(presentationMessage(base));
    expect(msg.startsWith(`{"ctx":"${PRESENTATION_CONTEXT}"`)).toBe(true);
    expect(msg).not.toBe(canonicalize(slip.body));
    const other = new TextDecoder().decode(presentationMessage({ ...base, slips: [{ body: slip.body, disclosures: slip.disclosures.slice(1, 2) }] }));
    expect(other).not.toBe(msg);
  });
});

describe("issuer seals → failed_seal", () => {
  async function tampered(mut: (p: Presentation) => void) {
    const h = harness();
    const req = h.request(h.create().sessionId);
    const p = clone(await answer(req));
    mut(p);
    return verifyPresentation(p, ctxFor(req));
  }

  it.each([
    ["Ed25519 half dropped", (p: Presentation) => delete (p.slips[0].seal as Partial<Presentation["slips"][0]["seal"]>).ed25519],
    ["ML-DSA-65 half dropped", (p: Presentation) => delete p.slips[1].seal.mldsa65],
    ["Ed25519 half corrupted", (p: Presentation) => (p.slips[0].seal.ed25519 = flip(p.slips[0].seal.ed25519))],
    ["ML-DSA-65 half corrupted", (p: Presentation) => (p.slips[1].seal.mldsa65 = flip(p.slips[1].seal.mldsa65!))],
    ["one body byte changed (exp)", (p: Presentation) => (p.slips[0].body.exp += 1)],
    ["status index changed", (p: Presentation) => (p.slips[0].body.status.index += 1)],
    ["seals swapped between slips", (p: Presentation) => ([p.slips[0].seal, p.slips[1].seal] = [p.slips[1].seal, p.slips[0].seal])],
    ["classical-only alg", (p: Presentation) => (p.slips[0].body.alg = "Ed25519")],
  ])("%s", async (_n, mut) => {
    const r = await tampered(mut);
    expect(r.result).toBe("failed_seal");
    expect(r.claims).toEqual({});
    expect(r.checks[0]).toEqual({ id: "issuer_seals", ok: false });
  });

  it("a slip sealed by another issuer key (same issuer id) fails", async () => {
    const rogue = generateHybridKeys();
    const { w, slips } = await walletWithSlips({ sk: rogue.sk });
    const h = harness();
    const req = h.request(h.create().sessionId);
    const p = await answer(req, { w, slips });
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "failed_seal" });
  });

  it("a slip from an unknown issuer id fails", async () => {
    const other = await walletWithSlips({ iss: "did:web:evil.example" });
    const h = harness();
    const req = h.request(h.create().sessionId);
    expect(await verifyPresentation(await answer(req, other), ctxFor(req))).toMatchObject({ result: "failed_seal", detail: expect.stringMatching(/unknown issuer/) });
  });
});

describe("disclosures → bad_disclosure", () => {
  async function setup() {
    const h = harness();
    const req = h.request(h.create().sessionId);
    return { h, req };
  }
  const slipOf = (type: string, who = A) => who.slips.find((s) => s.body.type === type)!;

  it("tampered disclosure value (ageOver18 re-encoded as false) fails", async () => {
    const { req } = await setup();
    const p = clone(await answer(req));
    const [salt, name] = decodeDisclosure(p.slips[0].disclosures[0]);
    p.slips[0].disclosures[0] = encodeDisclosure([salt, name, false]);
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_disclosure" });
  });

  it("a disclosure with one character changed fails", async () => {
    const { req } = await setup();
    const p = clone(await answer(req));
    const d = p.slips[0].disclosures[0];
    p.slips[0].disclosures[0] = d.slice(0, 3) + (d[3] === "A" ? "B" : "A") + d.slice(4);
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_disclosure" });
  });

  it("a fresh disclosure not in _sd fails", async () => {
    const { req } = await setup();
    const p = clone(await answer(req));
    p.slips[0].disclosures[0] = makeDisclosure("ageOver18", true).encoded;
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_disclosure" });
  });

  it("an extra, unrequested (but genuine) disclosure is rejected, not ignored", async () => {
    const { req } = await setup();
    const dl = slipOf("DrivingLicenceValid");
    // The holder signs it properly: the policy, not the signature, rejects it.
    const p = await buildPresentation(
      req,
      [
        { slip: slipOf("AgeOver18"), disclosures: pickDisclosures(slipOf("AgeOver18"), ["ageOver18"]) },
        { slip: dl, disclosures: pickDisclosures(dl, ["licenceValid", "vehicleClass"]) },
      ],
      A.w.holder,
    );
    const r = await verifyPresentation(p, ctxFor(req));
    expect(r).toMatchObject({ result: "bad_disclosure", detail: expect.stringMatching(/unrequested fact "vehicleClass"/) });
    expect(r.claims).toEqual({});
  });

  it("an extra, unrequested slip is rejected", async () => {
    const { req } = await setup();
    const id = slipOf("IdentityVerified");
    const p = await buildPresentation(
      req,
      [
        { slip: slipOf("AgeOver18"), disclosures: pickDisclosures(slipOf("AgeOver18"), ["ageOver18"]) },
        { slip: slipOf("DrivingLicenceValid"), disclosures: pickDisclosures(slipOf("DrivingLicenceValid"), ["licenceValid"]) },
        { slip: id, disclosures: pickDisclosures(id, ["identityVerified"]) },
      ],
      A.w.holder,
    );
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_disclosure", detail: expect.stringMatching(/not requested/) });
  });

  it("a missing requested claim fails", async () => {
    const { req } = await setup();
    const p = await buildPresentation(
      req,
      [
        { slip: slipOf("AgeOver18"), disclosures: [] },
        { slip: slipOf("DrivingLicenceValid"), disclosures: pickDisclosures(slipOf("DrivingLicenceValid"), ["licenceValid"]) },
      ],
      A.w.holder,
    );
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_disclosure", detail: expect.stringMatching(/missing: ageOver18/) });
  });

  it("a missing requested slip fails", async () => {
    const { req } = await setup();
    const p = await answer(req, A, [DELIVERY[0]]);
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_disclosure", detail: expect.stringMatching(/requested slip\(s\) missing: DrivingLicenceValid/) });
  });

  it("the same slip sent twice, or the same disclosure twice, fails", async () => {
    const { req } = await setup();
    const age = slipOf("AgeOver18");
    const d = pickDisclosures(age, ["ageOver18"]);
    const twiceSlip = await buildPresentation(req, [{ slip: age, disclosures: d }, { slip: age, disclosures: d }], A.w.holder);
    expect(await verifyPresentation(twiceSlip, ctxFor(req))).toMatchObject({ result: "bad_disclosure" });
    const dl = slipOf("DrivingLicenceValid");
    const twiceD = await buildPresentation(req, [{ slip: age, disclosures: [...d, ...d] }, { slip: dl, disclosures: pickDisclosures(dl, ["licenceValid"]) }], A.w.holder);
    expect(await verifyPresentation(twiceD, ctxFor(req))).toMatchObject({ result: "bad_disclosure" });
  });

  it("a disclosure moved to the other slip fails", async () => {
    const { req } = await setup();
    const p = clone(await answer(req));
    [p.slips[0].disclosures, p.slips[1].disclosures] = [p.slips[1].disclosures, p.slips[0].disclosures];
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_disclosure" });
  });
});

describe("expiry → expired", () => {
  it("an expired slip fails, after seals and disclosures pass", async () => {
    const short = await walletWithSlips({ ttl: 60 });
    const h = harness();
    const req = h.request(h.create().sessionId);
    const p = await answer(req, short);
    const r = await verifyPresentation(p, ctxFor(req, { now: new Date(T0 + 61_000) }));
    expect(r.result).toBe("expired");
    expect(r.checks.slice(0, 3).map((c) => c.ok)).toEqual([true, true, false]);
  });
});

describe("holder proof → bad_holder_proof", () => {
  async function base() {
    const h = harness();
    const req = h.request(h.create().sessionId);
    return { req, p: clone(await answer(req)) };
  }

  it("Ed25519 half missing", async () => {
    const { req, p } = await base();
    delete (p.holderProof as Partial<Presentation["holderProof"]>).ed25519;
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
  });

  it("ML-DSA-65 half missing", async () => {
    const { req, p } = await base();
    delete p.holderProof.mldsa65;
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
  });

  it("either half corrupted", async () => {
    const { req, p } = await base();
    expect(await verifyPresentation({ ...p, holderProof: { ...p.holderProof, ed25519: flip(p.holderProof.ed25519) } }, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
    expect(await verifyPresentation({ ...p, holderProof: { ...p.holderProof, mldsa65: flip(p.holderProof.mldsa65!) } }, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
  });

  it("signed by a different holder's keys (a stolen copy of A's slips, B's wallet)", async () => {
    const { req } = await base();
    const matches = matchRequest(req.required, A.slips, A.w.holder.publicKeys, new Date(T0));
    const chosen = matches.map((m) => ({ slip: m.slip!, disclosures: pickDisclosures(m.slip!, m.requested.claims) }));
    // buildPresentation refuses slips not bound to the signer...
    await expect(buildPresentation(req, chosen, B.w.holder)).rejects.toThrow(/not bound/);
    // ...so forge it by hand: B signs the right message over A's slips.
    const slips = chosen.map((c) => ({ body: c.slip.body, seal: c.slip.seal, disclosures: c.disclosures }));
    const holderProof = await B.w.holder.sign(presentationMessage({ ...req, slips }));
    const p: Presentation = { v: 1, sessionId: req.sessionId, nonce: req.nonce, verifierId: req.verifierId, slips, holderProof };
    expect(await verifyPresentation(p, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
  });

  it("mixing one half from each holder fails", async () => {
    const { req, p } = await base();
    const bSig = await B.w.holder.sign(presentationMessage({ ...req, slips: p.slips }));
    expect(await verifyPresentation({ ...p, holderProof: { ed25519: p.holderProof.ed25519, mldsa65: bSig.mldsa65 } }, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
    expect(await verifyPresentation({ ...p, holderProof: { ed25519: bSig.ed25519, mldsa65: p.holderProof.mldsa65 } }, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
  });

  it("slips bound to two different holders fail", async () => {
    const { req } = await base();
    const age = A.slips.find((s) => s.body.type === "AgeOver18")!;
    const dl = B.slips.find((s) => s.body.type === "DrivingLicenceValid")!;
    const slips = [
      { body: age.body, seal: age.seal, disclosures: pickDisclosures(age, ["ageOver18"]) },
      { body: dl.body, seal: dl.seal, disclosures: pickDisclosures(dl, ["licenceValid"]) },
    ];
    const holderProof = await A.w.holder.sign(presentationMessage({ ...req, slips }));
    const r = await verifyPresentation({ v: 1, sessionId: req.sessionId, nonce: req.nonce, verifierId: req.verifierId, slips, holderProof }, ctxFor(req));
    expect(r).toMatchObject({ result: "bad_holder_proof", detail: expect.stringMatching(/different holders/) });
  });

  it("an issuer-style signature (hybridSign over the message with other keys) fails", async () => {
    const { req, p } = await base();
    const k = generateHybridKeys();
    const sig = hybridSign(presentationMessage({ ...req, slips: p.slips }), k.sk);
    expect(await verifyPresentation({ ...p, holderProof: sig }, ctxFor(req))).toMatchObject({ result: "bad_holder_proof" });
  });
});

describe("status-list hook (phase 5)", () => {
  it("revoked, a throw (fails closed), and passed", async () => {
    const h = harness();
    const req = h.request(h.create().sessionId);
    const p = await answer(req);
    expect(await verifyPresentation(p, ctxFor(req, { isRevoked: async (s) => s.index === p.slips[1].body.status.index }))).toMatchObject({ result: "revoked" });
    expect(await verifyPresentation(p, ctxFor(req, { isRevoked: async () => { throw new RangeError("index out of range"); } }))).toMatchObject({ result: "revoked" });
    const ok = await verifyPresentation(p, ctxFor(req, { isRevoked: async () => false }));
    expect(ok.result).toBe("valid");
    expect(ok.checks.at(-1)).toEqual({ id: "status", ok: true });
  });
});

describe("sessions: single use, expiry, poll token", () => {
  it("a session cannot be used twice (replay after use)", async () => {
    const h = harness();
    const s = h.create();
    const p = await answer(h.request(s.sessionId));
    expect((await h.present(s.sessionId, p)).status).toBe(200);
    const again = await h.present(s.sessionId, p);
    expect(again.status).toBe(409);
    expect(handleGetRequest(s.sessionId, h.deps).status).toBe(409);
  });

  it("a rejected presentation also uses the session up", async () => {
    const h = harness();
    const s = h.create();
    const p = clone(await answer(h.request(s.sessionId)));
    const good = clone(p);
    delete p.holderProof.mldsa65;
    expect((await h.present(s.sessionId, p)).body).toMatchObject({ result: "bad_holder_proof" });
    expect((await h.present(s.sessionId, good)).status).toBe(409);
  });

  it("two concurrent posts: exactly one is verified", async () => {
    const h = harness();
    const s = h.create();
    const p = await answer(h.request(s.sessionId));
    const rs = await Promise.all([h.present(s.sessionId, p), h.present(s.sessionId, p)]);
    expect(rs.map((r) => r.status).sort()).toEqual([200, 409]);
  });

  it("malformed bodies are refused with 400 and do not use the session up", async () => {
    const h = harness();
    const s = h.create();
    const p = await answer(h.request(s.sessionId));
    expect((await h.present(s.sessionId, "not json")).status).toBe(400);
    expect((await h.present(s.sessionId, { ...p, extra: 1 })).status).toBe(400);
    expect((await h.present(s.sessionId, { ...p, slips: [] })).status).toBe(400);
    expect((await h.present(s.sessionId, { ...p, v: 2 })).status).toBe(400);
    const badBody = clone(p) as unknown as { slips: { body: Record<string, unknown> }[] };
    badBody.slips[0].body.claims = { ageOver18: true };
    expect((await h.present(s.sessionId, badBody)).status).toBe(400);
    expect((await h.present(s.sessionId, p)).body).toMatchObject({ result: "valid" });
  });

  it("an expired session refuses GET and POST, and the poll says expired", async () => {
    const h = harness();
    const s = h.create();
    const p = await answer(h.request(s.sessionId));
    h.advance(5 * 60_000);
    expect(handleGetRequest(s.sessionId, h.deps).status).toBe(410);
    expect((await h.present(s.sessionId, p)).status).toBe(410);
    expect(h.poll(s).body).toEqual({ status: "expired" });
    h.advance(5 * 60_000); // tombstone dropped
    expect(h.poll(s).status).toBe(404);
  });

  it("the result (with the facts) is dropped a few minutes after it is reached", async () => {
    const h = harness();
    const s = h.create();
    await h.present(s.sessionId, await answer(h.request(s.sessionId)));
    h.advance(4 * 60_000);
    expect((h.poll(s).body as PollBody).status).toBe("done");
    h.advance(60_000);
    expect(h.poll(s).status).toBe(404);
    expect(h.sessions.size()).toBe(0);
  });

  it("polling needs the poll token", () => {
    const h = harness();
    const s = h.create();
    expect(handlePollSession(s.sessionId, null, h.deps).status).toBe(403);
    expect(handlePollSession(s.sessionId, s.pollToken.slice(1) + "A", h.deps).status).toBe(403);
    expect(handlePollSession("AAAAAAAAAAAAAAAAAAAAAA", s.pollToken, h.deps).status).toBe(404);
    // The wallet-facing request never contains the poll token.
    expect(JSON.stringify(h.request(s.sessionId))).not.toContain(s.pollToken);
  });

  it("unknown or malformed session ids are 404", async () => {
    const h = harness();
    expect(handleGetRequest("../etc", h.deps).status).toBe(404);
    expect(handleGetRequest("AAAAAAAAAAAAAAAAAAAAAA", h.deps).status).toBe(404);
    expect((await h.present("AAAAAAAAAAAAAAAAAAAAAA", "{}")).status).toBe(400); // shape is checked before the id
  });

  it("a full store refuses new sessions (503)", () => {
    const sessions = createSessionStore({ maxSessions: 2 });
    const v = getVerifier("swiftdrop-delivery")!;
    expect(sessions.create(v, DELIVERY)).not.toBeNull();
    expect(sessions.create(v, DELIVERY)).not.toBeNull();
    expect(handleCreateSession(JSON.stringify({ verifierId: v.id, required: DELIVERY }), { store: sessions }).status).toBe(503);
  });

  it("expired unanswered sessions do not block new ones when the store is full", () => {
    let t = 1_000_000;
    const sessions = createSessionStore({ maxSessions: 2, now: () => t });
    const v = getVerifier("swiftdrop-delivery")!;
    expect(sessions.create(v, DELIVERY)).not.toBeNull();
    expect(sessions.create(v, DELIVERY)).not.toBeNull();
    t += 5 * 60_000 + 1;
    expect(sessions.create(v, DELIVERY)).not.toBeNull();
    expect(sessions.size()).toBe(2);
  });

  it("issuer keys unavailable: 500 and the session is not used up", async () => {
    const h = harness();
    const s = h.create();
    const p = await answer(h.request(s.sessionId));
    const broken = await handlePresent(s.sessionId, JSON.stringify(p), { ...h.deps, issuer: () => { throw new Error("ISSUER_ID is not set"); } });
    expect(broken.status).toBe(500);
    expect((await h.present(s.sessionId, p)).body).toMatchObject({ result: "valid" });
  });

  it("rate limits: 429", async () => {
    const h = harness();
    expect(handleCreateSession(JSON.stringify({ verifierId: "swiftdrop-delivery", required: DELIVERY }), { store: h.sessions, allow: () => false }).status).toBe(429);
    const s = h.create();
    expect((await handlePresent(s.sessionId, "{}", { ...h.deps, allow: () => false })).status).toBe(429);
  });
});

describe("POST /api/sessions validation", () => {
  const post = (body: unknown) => handleCreateSession(typeof body === "string" ? body : JSON.stringify(body), { store: createSessionStore() });
  it.each([
    ["not JSON", "nope"],
    ["array", []],
    ["unknown verifier", { verifierId: "evil", required: DELIVERY }],
    ["verifierCategory in the body", { verifierId: "swiftdrop-delivery", verifierCategory: "lending", required: DELIVERY }],
    ["no required", { verifierId: "swiftdrop-delivery" }],
    ["empty required", { verifierId: "swiftdrop-delivery", required: [] }],
    ["unknown type", { verifierId: "swiftdrop-delivery", required: [{ type: "Superuser", claims: ["x"] }] }],
    ["repeated type", { verifierId: "swiftdrop-delivery", required: [DELIVERY[0], DELIVERY[0]] }],
    ["empty claims", { verifierId: "swiftdrop-delivery", required: [{ type: "AgeOver18", claims: [] }] }],
    ["bad claim name", { verifierId: "swiftdrop-delivery", required: [{ type: "AgeOver18", claims: ["a b"] }] }],
    ["repeated claim", { verifierId: "swiftdrop-delivery", required: [{ type: "AgeOver18", claims: ["x", "x"] }] }],
    ["extra entry field", { verifierId: "swiftdrop-delivery", required: [{ ...DELIVERY[0], why: "x" }] }],
    ["too large", JSON.stringify({ verifierId: "swiftdrop-delivery", required: DELIVERY, pad: "x".repeat(5000) })],
  ])("rejects %s", (_n, body) => {
    expect([400, 413]).toContain(post(body).status);
  });

  it("category comes from the server's verifier list", () => {
    const r = post({ verifierId: "cityride-rides", required: [{ type: "DrivingLicenceValid", claims: ["licenceValid"] }] });
    expect(r.status).toBe(201);
    expect((r.body as CreatedSession).verifier.category).toBe("ride_hailing");
  });

  it("a verifier may only ask for facts on its own list", () => {
    expect(post({ verifierId: "swiftdrop-delivery", required: [{ type: "IdentityVerified", claims: ["name"] }] }).status).toBe(400);
    expect(post({ verifierId: "swiftdrop-delivery", required: [{ type: "AgeOver18", claims: ["ageOver18", "birthYear"] }] }).status).toBe(400);
    expect(post({ verifierId: "cityride-rides", required: DELIVERY }).status).toBe(400);
    expect(post({ verifierId: "swiftdrop-delivery", required: [{ type: "AgeOver18", claims: ["ageOver18"] }] }).status).toBe(201);
  });

  it("parseRequired copies its input", () => {
    const input = [{ type: "AgeOver18", claims: ["ageOver18"] }];
    const r = parseRequired(input);
    if (!r.ok) throw new Error(r.error);
    input[0].claims.push("x");
    expect(r.value[0].claims).toEqual(["ageOver18"]);
  });
});

describe("wallet helpers", () => {
  it("parseRequestUrl accepts same-origin /v/{id} links only", () => {
    const origin = "https://demo.trycloudflare.com";
    const id = "AbCdEfGhIjKlMnOpQrStUv";
    expect(parseRequestUrl(`${origin}/v/${id}`, origin)).toEqual({ url: `${origin}/v/${id}`, sessionId: id });
    expect(parseRequestUrl(`/v/${id}`, origin).url).toBe(`${origin}/v/${id}`);
    expect(() => parseRequestUrl(`https://evil.example/v/${id}`, origin)).toThrow(/another site/);
    expect(() => parseRequestUrl(`${origin}/api/issue`, origin)).toThrow(/not a Qrypta request/);
    expect(() => parseRequestUrl(`${origin}/v/short`, origin)).toThrow(/not a Qrypta request/);
    expect(() => parseRequestUrl(`http://demo.trycloudflare.com/v/${id}`, origin)).toThrow(/another site/);
  });

  it("matchRequest picks the newest unexpired slip bound to this wallet and lists missing facts", async () => {
    const later = await issueTo(A.w.holder.publicKeys, { now: new Date(T0 + 1000_000) });
    const expired = await issueTo(A.w.holder.publicKeys, { now: new Date(T0 - 400 * 24 * 3600_000) });
    const all = [...expired, ...A.slips, ...later, ...B.slips];
    const m = matchRequest([{ type: "AgeOver18", claims: ["ageOver18", "nope"] }, { type: "BankAccountVerified", claims: ["accountVerified"] }], all, A.w.holder.publicKeys, new Date(T0 + 2000_000));
    expect(m[0].slip!.body.iat).toBe(Math.floor((T0 + 1000_000) / 1000));
    expect(m[0].facts.map((f) => f.name)).toEqual(["ageOver18"]);
    expect(m[0].missing).toEqual(["nope"]);
    expect(m[1].slip).toBeNull();
  });

  it("pickDisclosures throws for a fact the slip does not hold", () => {
    expect(() => pickDisclosures(A.slips[0], ["nope"])).toThrow(/no fact/);
  });

  it("buildPresentation refuses disclosures that are not from the slip", async () => {
    const age = A.slips.find((s) => s.body.type === "AgeOver18")!;
    await expect(buildPresentation({ sessionId: "s", nonce: "n", verifierId: "v" }, [{ slip: age, disclosures: [makeDisclosure("ageOver18", true).encoded] }], A.w.holder)).rejects.toThrow(/not part of/);
  });

  it("parsePresentationRequest rejects a request for another session", () => {
    const h = harness();
    const s = h.create();
    expect(parsePresentationRequest(h.request(s.sessionId), "AAAAAAAAAAAAAAAAAAAAAA").ok).toBe(false);
  });

  it("a locked wallet cannot sign", async () => {
    const { w, slips } = await walletWithSlips();
    const h = harness();
    const req = h.request(h.create().sessionId);
    w.holder.wipe();
    await expect(answer(req, { w, slips })).rejects.toThrow(/locked/);
  });
});

describe("parsePresentation", () => {
  it("round-trips a real presentation", async () => {
    const h = harness();
    const p = await answer(h.request(h.create().sessionId));
    const r = parsePresentation(clone(p));
    expect(r.ok && r.value).toEqual(p);
  });

  it("does not let __proto__ keys through", async () => {
    const h = harness();
    const p = await answer(h.request(h.create().sessionId));
    const raw = JSON.stringify(p).replace('"v":1', '"v":1,"__proto__":{"x":1}');
    expect(parsePresentation(JSON.parse(raw)).ok).toBe(false);
  });
});
