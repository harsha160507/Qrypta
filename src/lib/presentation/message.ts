// The exact bytes the holder signs in a presentation (§7.2 step 2). Shared by the wallet
// (build.ts) and the verifier (verify.ts). Safe for client and server.
//
//   msg = UTF-8( canonicalize({
//     ctx:        "qrypta-presentation/v1",            // domain separation
//     sessionId:  <session id from the request URL>,
//     nonce:      <session nonce, base64url>,
//     verifierId: <verifier id from the session>,
//     slips: [ { id: <slip id = base64url(SHA-256(canonical body))>,
//                disclosures: [ base64url(SHA-256(disclosure)), ... in presented order ] },
//              ... in presented order ]
//   }) )
//
// canonicalize sorts keys, so the bytes are deterministic. `ctx` keeps a holder proof from
// ever being valid as a slip body, a reissue request (phase 7) or anything else signed with
// the same keys. Binding the slip ids and disclosure hashes means a relay cannot swap a slip
// or drop or add a fact without breaking both holder signatures. Both holder keys sign these
// same bytes; the proof is valid only if both verify (hybridVerify).
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { hashDisclosure } from "@/lib/sd/disclosure";
import { slipIdFromBody } from "@/lib/slips/id";
import type { SlipBody } from "@/lib/types/slip";

export const PRESENTATION_CONTEXT = "qrypta-presentation/v1";

export interface PresentationBinding {
  sessionId: string;
  nonce: string;
  verifierId: string;
  slips: { body: SlipBody; disclosures: string[] }[];
}

export function presentationMessage(b: PresentationBinding): Uint8Array {
  return utf8(
    canonicalize({
      ctx: PRESENTATION_CONTEXT,
      sessionId: b.sessionId,
      nonce: b.nonce,
      verifierId: b.verifierId,
      slips: b.slips.map((s) => ({ id: slipIdFromBody(s.body), disclosures: s.disclosures.map(hashDisclosure) })),
    }),
  );
}
