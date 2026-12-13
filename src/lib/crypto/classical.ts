// Classical-only Ed25519 checks, for LEGACY slips and LEGACY holder keys on the upgrade path
// (POST /api/reissue, §7.7) and nothing else. A legacy slip carries one seal (alg "Ed25519")
// and may be bound to an Ed25519-only holder key; the bank trusts either only to re-seal the
// slip under the double seal, and only before REISSUE_CLASSICAL_CUTOFF.
//
// Never use this to accept a slip or a presentation: those go through hybridVerify (both
// algorithms must pass), which stays strict and rejects legacy keys and seals.
import { ed25519 } from "@noble/curves/ed25519.js";
import { fromB64u, toB64u } from "./encoding";
import { LENGTHS } from "./hybrid";

function decode(v: unknown, len: number): Uint8Array | null {
  if (typeof v !== "string" || !/^[A-Za-z0-9_-]+$/.test(v)) return null;
  try {
    const b = fromB64u(v);
    return b.length === len ? b : null;
  } catch {
    return null;
  }
}

/** Ed25519 only, strict RFC 8032 (zip215: false). Base64url signature and key. Never throws. */
export function classicalVerify(msg: Uint8Array, signature: string | undefined, publicKey: string | undefined): boolean {
  try {
    if (!(msg instanceof Uint8Array)) return false;
    const sig = decode(signature, LENGTHS.ed25519.signature);
    const pk = decode(publicKey, LENGTHS.ed25519.publicKey);
    if (!sig || !pk) return false;
    return ed25519.verify(sig, msg, pk, { zip215: false }) === true;
  } catch {
    return false;
  }
}

/** Ed25519 only. Issuer side: seals the demo's legacy slips (slips/legacy.ts). */
export function classicalSign(msg: Uint8Array, ed25519Sk: Uint8Array): string {
  return toB64u(ed25519.sign(msg, ed25519Sk));
}
