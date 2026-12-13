// Verifier side (§7.3). Checks run in this order and stop at the first failure:
//   1. both issuer seals (hybridVerify against the issuer's public keys)  -> failed_seal
//   2. every disclosure hashes into its slip's _sd; every required fact is there and every
//      other fact is one of the request's optional ones (missing required or unrequested
//      facts / slips are refused)                                            -> bad_disclosure
//   3. exp -> expired; then the echoed session id, nonce and verifier id must match the
//      session, and both holder signatures must verify against `sub`        -> bad_holder_proof
//   4. status-list bit via the `isRevoked` hook (omitted = not checked; a throw or
//      timeout fails closed)                                                 -> revoked
// session-handler.ts then posts one fraud event per slip, using the recomputed `slipIds`.
// Pure apart from the optional hook: safe for client and server, no secret keys involved.
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { hybridVerify } from "@/lib/crypto/hybrid";
import { hashDisclosure, verifyDisclosure } from "@/lib/sd/disclosure";
import type { IssuerInfo } from "@/lib/slips/check";
import { slipIdFromBody } from "@/lib/slips/id";
import { HYBRID_ALG, type ClaimType, type Presentation, type RequestedSlip, type StatusRef, type VerifyResult } from "@/lib/types/slip";
import { presentationMessage } from "./message";

export type CheckId = "issuer_seals" | "disclosures" | "expiry" | "holder_proof" | "status";
export const CHECK_ORDER: readonly CheckId[] = ["issuer_seals", "disclosures", "expiry", "holder_proof", "status"];

/** ok: true = passed, false = failed, null = not run (an earlier check failed) or not checked yet. */
export interface CheckRow {
  id: CheckId;
  ok: boolean | null;
}

/** Disclosed facts, by slip type then claim name. */
export type DisclosedClaims = Partial<Record<ClaimType, Record<string, unknown>>>;

export interface VerifyContext {
  /** From the verifier's own session record, never from the presentation. */
  sessionId: string;
  nonce: string;
  verifierId: string;
  required: RequestedSlip[];
  /** Issuer id and public keys (server: issuerPublicInfo(); never secret keys). */
  issuer: IssuerInfo;
  now?: Date;
  /**
   * Status-list lookup, true = revoked (status-list/publish.ts createStatusChecker, with a
   * timeout). Omitted = not checked (the status row stays null, never passed). A throw fails
   * closed as `revoked`.
   */
  isRevoked?: (ref: StatusRef) => Promise<boolean>;
}

export interface VerifyOutcome {
  result: VerifyResult;
  /** Which check failed and why, for the verifier screen. Never contains claim values. */
  detail: string;
  checks: CheckRow[];
  /** Only when result is "valid": the required facts plus any optional ones the holder chose. */
  claims: DisclosedClaims;
  /** Slip ids recomputed from the bodies (the fraud log fingerprints these). */
  slipIds: string[];
  /**
   * Index of the slip the failure belongs to, for failures that are about one slip (its seal,
   * a disclosure, expiry, revocation). Absent for presentation-wide failures (holder proof,
   * missing slips) and on success. The fraud log blames only this slip.
   */
  failedSlip?: number;
  /** "revoked" because the status list could not be read (fails closed), not because a bit is set. */
  statusUnavailable?: true;
}

export async function verifyPresentation(p: Presentation, ctx: VerifyContext): Promise<VerifyOutcome> {
  const checks: CheckRow[] = CHECK_ORDER.map((id) => ({ id, ok: null }));
  const mark = (id: CheckId, ok: boolean) => {
    checks.find((c) => c.id === id)!.ok = ok;
  };
  const slipIds = p.slips.map((s) => slipIdFromBody(s.body));
  const fail = (result: VerifyResult, id: CheckId, detail: string, slip?: number, extra: Partial<VerifyOutcome> = {}): VerifyOutcome => {
    mark(id, false);
    return { result, detail, checks, claims: {}, slipIds, ...(slip === undefined ? {} : { failedSlip: slip }), ...extra };
  };
  const label = (i: number) => `slip ${i + 1} (${p.slips[i].body.type})`;

  // 1. Both issuer seals, over the canonical body as received.
  for (let i = 0; i < p.slips.length; i++) {
    const { body, seal } = p.slips[i];
    if (body.iss !== ctx.issuer.issuer) return fail("failed_seal", "issuer_seals", `${label(i)}: unknown issuer`, i);
    if (body.alg !== HYBRID_ALG) return fail("failed_seal", "issuer_seals", `${label(i)}: not double-sealed (${body.alg})`, i);
    if (!hybridVerify(utf8(canonicalize(body)), seal, ctx.issuer.keys)) {
      return fail("failed_seal", "issuer_seals", `${label(i)}: issuer seal does not verify (both Ed25519 and ML-DSA-65 must pass)`, i);
    }
  }
  mark("issuer_seals", true);

  // 2. Disclosures: each in _sd, no repeats, all required facts, nothing outside the request.
  const claims: DisclosedClaims = {};
  const seenTypes = new Set<string>();
  for (let i = 0; i < p.slips.length; i++) {
    const { body, disclosures } = p.slips[i];
    const want = ctx.required.find((r) => r.type === body.type);
    if (!want) return fail("bad_disclosure", "disclosures", `${label(i)}: this slip type was not requested`, i);
    if (seenTypes.has(body.type)) return fail("bad_disclosure", "disclosures", `${label(i)}: slip type sent twice`, i);
    seenTypes.add(body.type);
    if (new Set(disclosures.map(hashDisclosure)).size !== disclosures.length) {
      return fail("bad_disclosure", "disclosures", `${label(i)}: a disclosure is repeated`, i);
    }
    const allowed = new Set([...want.claims, ...(want.optional ?? [])]);
    const facts = new Map<string, unknown>(); // a Map: claim names like "__proto__" stay plain data
    for (const d of disclosures) {
      const decoded = verifyDisclosure(d, body._sd);
      if (!decoded) return fail("bad_disclosure", "disclosures", `${label(i)}: a disclosure does not match the sealed hashes`, i);
      const [, name, value] = decoded;
      if (facts.has(name)) return fail("bad_disclosure", "disclosures", `${label(i)}: fact "${name.slice(0, 64)}" disclosed twice`, i);
      // Policy: unrequested facts are refused, not silently ignored (share only what was asked).
      if (!allowed.has(name)) return fail("bad_disclosure", "disclosures", `${label(i)}: unrequested fact "${name.slice(0, 64)}" disclosed`, i);
      facts.set(name, value);
    }
    const missing = want.claims.filter((c) => !facts.has(c));
    if (missing.length) return fail("bad_disclosure", "disclosures", `${label(i)}: requested fact(s) missing: ${missing.join(", ")}`, i);
    // Object.fromEntries defines own properties, so a "__proto__" name cannot change the prototype.
    claims[body.type] = Object.fromEntries(facts);
  }
  const missingTypes = ctx.required.filter((r) => !seenTypes.has(r.type)).map((r) => r.type);
  if (missingTypes.length) return fail("bad_disclosure", "disclosures", `requested slip(s) missing: ${missingTypes.join(", ")}`);
  mark("disclosures", true);

  // 3a. Expiry.
  const nowMs = (ctx.now ?? new Date()).getTime();
  for (let i = 0; i < p.slips.length; i++) {
    if (p.slips[i].body.exp * 1000 <= nowMs) return fail("expired", "expiry", `${label(i)}: expired`, i);
  }
  mark("expiry", true);

  // 3b. Holder binding: session values, one shared holder, both holder signatures.
  if (p.sessionId !== ctx.sessionId || p.nonce !== ctx.nonce || p.verifierId !== ctx.verifierId) {
    return fail("bad_holder_proof", "holder_proof", "presentation was made for a different session, nonce or verifier");
  }
  const sub = p.slips[0].body.sub;
  if (!sub.mldsa65) return fail("bad_holder_proof", "holder_proof", "holder key is not hybrid");
  if (p.slips.some((s) => s.body.sub.ed25519 !== sub.ed25519 || s.body.sub.mldsa65 !== sub.mldsa65)) {
    return fail("bad_holder_proof", "holder_proof", "slips are bound to different holders");
  }
  // The signed message is rebuilt from the session record, not from echoed fields.
  const msg = presentationMessage({ sessionId: ctx.sessionId, nonce: ctx.nonce, verifierId: ctx.verifierId, slips: p.slips });
  if (!hybridVerify(msg, p.holderProof, sub)) {
    return fail("bad_holder_proof", "holder_proof", "holder signatures do not verify (both Ed25519 and ML-DSA-65 must pass)");
  }
  mark("holder_proof", true);

  // 4. Status list. Without the hook the row stays null: shown as "not checked".
  if (ctx.isRevoked) {
    for (let i = 0; i < p.slips.length; i++) {
      let revoked: boolean;
      try {
        revoked = (await ctx.isRevoked(p.slips[i].body.status)) !== false;
      } catch {
        return fail("revoked", "status", `${label(i)}: status could not be checked (fails closed)`, i, { statusUnavailable: true });
      }
      if (revoked) return fail("revoked", "status", `${label(i)}: revoked by the issuer`, i);
    }
    mark("status", true);
  }

  return { result: "valid", detail: ctx.isRevoked ? "all checks passed" : "all checks passed (revocation not checked yet)", checks, claims, slipIds };
}
