// Demo step 4 (§7.8, "tampering fails"): take a real slip, change one byte of its signed
// body or drop one of its two seals, and check it again exactly like a verifier would
// (hybridVerify: valid only if both seals verify). Pure; used by the /issuer page.
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { hybridVerify, hybridVerifyDetailed } from "@/lib/crypto/hybrid";
import type { HolderKeys, Seal, Slip } from "@/lib/types/slip";

export const TAMPER_KINDS = ["flip_body_byte", "drop_mldsa65", "drop_ed25519"] as const;
export type TamperKind = (typeof TAMPER_KINDS)[number];

export const TAMPER_LABELS: Record<TamperKind, string> = {
  flip_body_byte: "Change one byte of the slip",
  drop_mldsa65: "Drop the ML-DSA-65 seal",
  drop_ed25519: "Drop the Ed25519 seal",
};

export interface TamperResult {
  kind: TamperKind;
  /** What was changed, in words. */
  change: string;
  /** Each seal checked on its own (display only). */
  seals: { ed25519: boolean; mldsa65: boolean };
  /** The real decision: both seals must verify. Must be false for every tamper. */
  accepted: boolean;
}

const show = (b: number) => (b >= 0x21 && b <= 0x7e ? `'${String.fromCharCode(b)}'` : `0x${b.toString(16).padStart(2, "0")}`);

/**
 * The signed bytes with one byte changed: the middle byte, lowest bit flipped (a byte that
 * would become a quote or backslash gets bit 1 flipped instead, so it stays a printable change).
 */
export function flipOneByte(msg: Uint8Array): { bytes: Uint8Array; index: number; from: number; to: number } {
  if (msg.length === 0) throw new Error("nothing to change");
  const bytes = msg.slice();
  const index = Math.floor(bytes.length / 2);
  const from = bytes[index];
  let to = from ^ 0x01;
  if (to === 0x22 || to === 0x5c) to = from ^ 0x02;
  bytes[index] = to;
  return { bytes, index, from, to };
}

/** Tamper with `slip` one way and verify it against the issuer's public keys. */
export function tamperTest(slip: Pick<Slip, "body" | "seal">, issuerKeys: HolderKeys, kind: TamperKind): TamperResult {
  let msg: Uint8Array = utf8(canonicalize(slip.body));
  let seal: Seal = { ...slip.seal };
  let change: string;
  if (kind === "flip_body_byte") {
    const f = flipOneByte(msg);
    msg = f.bytes;
    change = `byte ${f.index} of ${msg.length} in the signed body: ${show(f.from)} → ${show(f.to)}; both seals kept`;
  } else if (kind === "drop_mldsa65") {
    seal = { ed25519: slip.seal.ed25519 };
    change = "ML-DSA-65 seal removed; body and Ed25519 seal untouched";
  } else {
    // Seal.ed25519 is required by the type: an empty string is "no Ed25519 seal".
    seal = { ed25519: "", mldsa65: slip.seal.mldsa65 };
    change = "Ed25519 seal removed; body and ML-DSA-65 seal untouched";
  }
  const d = hybridVerifyDetailed(msg, seal, issuerKeys);
  return { kind, change, seals: { ed25519: d.ed25519, mldsa65: d.mldsa65 }, accepted: hybridVerify(msg, seal, issuerKeys) };
}
