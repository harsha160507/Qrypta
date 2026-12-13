// Double seal: Ed25519 + ML-DSA-65. Valid only if BOTH verify (§2, §7.1, §7.3).
// TODO: wire up @noble/curves (ed25519) and @noble/post-quantum (ml_dsa65).
import type { Seal } from "@/lib/types/slip";

export interface HybridSecretKeys { ed25519: Uint8Array; mldsa65: Uint8Array }
export interface HybridPublicKeys { ed25519: Uint8Array; mldsa65: Uint8Array }

export function generateHybridKeys(): { sk: HybridSecretKeys; pk: HybridPublicKeys } {
  throw new Error("TODO: ed25519.keygen() + ml_dsa65.keygen()");
}

export function hybridSign(_msg: Uint8Array, _sk: HybridSecretKeys): Seal {
  throw new Error("TODO: sign with both algorithms");
}

export function hybridVerify(_msg: Uint8Array, _seal: Seal, _pk: HybridPublicKeys): boolean {
  throw new Error("TODO: return ed25519.verify(...) && ml_dsa65.verify(...)");
}
