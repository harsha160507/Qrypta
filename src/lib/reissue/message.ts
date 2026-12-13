// The upgrade request (§7.7) and the exact bytes its signatures cover. Shared by the wallet
// (build.ts) and the bank (handler.ts). Safe for client and server.
//
//   msg = UTF-8( canonicalize({
//     ctx:           "qrypta-reissue/v1",       // domain separation (never a presentation)
//     oldSlipId:     base64url(SHA-256(canonical old body)) = hash(body), recomputed
//     newHolderKeys: { ed25519, mldsa65 },
//     nonce:         <one-time challenge from GET /api/reissue/challenge>,
//     issuerId:      <the bank being asked>,
//     timestamp:     <ms since epoch, wallet clock>
//   }) )
//
// Three signatures over these same bytes:
//   sigOld  the OLD holder key(s) of the slip's `sub`: Ed25519 only on a legacy slip, both
//           halves if the old key was hybrid. It covers newHolderKeys, so swapping in other
//           keys breaks it.
//   sigNew  BOTH new holder keys (proof of possession): the bank never binds a slip to keys
//           the requester does not hold.
// The old issuer seal is checked separately against the old body; `ctx` keeps these bytes
// from ever being valid as a slip body or a presentation holder proof.
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { slipIdFromBody } from "@/lib/slips/id";
import type { HolderKeys, Seal, SlipBody } from "@/lib/types/slip";

export const REISSUE_CONTEXT = "qrypta-reissue/v1";

export interface ReissueRequest {
  /** The old slip as the wallet holds it: signed body and the bank's old seal. No disclosures. */
  oldSlip: { body: SlipBody; seal: Seal };
  newHolderKeys: Required<HolderKeys>;
  nonce: string;
  issuerId: string;
  timestamp: number;
}

/** What the wallet POSTs to /api/reissue. */
export interface SignedReissueRequest {
  request: ReissueRequest;
  sigOld: Seal;
  sigNew: Seal;
}

export function reissueMessage(r: ReissueRequest): Uint8Array {
  return utf8(
    canonicalize({
      ctx: REISSUE_CONTEXT,
      oldSlipId: slipIdFromBody(r.oldSlip.body),
      newHolderKeys: { ed25519: r.newHolderKeys.ed25519, mldsa65: r.newHolderKeys.mldsa65 },
      nonce: r.nonce,
      issuerId: r.issuerId,
      timestamp: r.timestamp,
    }),
  );
}

/** A slip whose upgrade rests on classical crypto: one seal, or an Ed25519-only holder key. */
export function isClassicalSlip(body: SlipBody): boolean {
  return body.alg !== "Ed25519+ML-DSA-65" || !body.sub.mldsa65;
}
