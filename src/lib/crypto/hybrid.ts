// Double seal: Ed25519 + ML-DSA-65. Valid only if BOTH verify (§2, §7.1, §7.3).
// Used for the issuer seal on slips and for the holder proof in presentations.
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { randomBytes } from "@noble/hashes/utils.js";
import type { HolderKeys, Seal } from "@/lib/types/slip";
import { fromB64u, toB64u } from "./encoding";

/** Ed25519: 32-byte secret key. ML-DSA-65: full 4,032-byte expanded secret key. */
export interface HybridSecretKeys { ed25519: Uint8Array; mldsa65: Uint8Array }
/** Ed25519: 32 bytes. ML-DSA-65: 1,952 bytes. */
export interface HybridPublicKeys { ed25519: Uint8Array; mldsa65: Uint8Array }
/** 32-byte seeds from which both key pairs are derived deterministically. */
export interface HybridSeeds { ed25519: Uint8Array; mldsa65: Uint8Array }

export const SEED_LENGTH = 32;
export const LENGTHS = {
  ed25519: { publicKey: 32, signature: 64 },
  mldsa65: { publicKey: ml_dsa65.lengths.publicKey!, signature: ml_dsa65.lengths.signature! },
} as const;

/** Fresh random seeds (32 bytes each). */
export function generateHybridSeeds(): HybridSeeds {
  return { ed25519: randomBytes(SEED_LENGTH), mldsa65: randomBytes(SEED_LENGTH) };
}

/** Deterministically derive both key pairs from their 32-byte seeds. */
export function hybridKeysFromSeeds(seeds: HybridSeeds): { sk: HybridSecretKeys; pk: HybridPublicKeys } {
  if (seeds.ed25519.length !== SEED_LENGTH || seeds.mldsa65.length !== SEED_LENGTH) {
    throw new Error(`hybrid seeds must be ${SEED_LENGTH} bytes each`);
  }
  // keygen(seed) may keep a reference to the seed buffer, so pass copies.
  const ed = ed25519.keygen(Uint8Array.from(seeds.ed25519));
  const pq = ml_dsa65.keygen(Uint8Array.from(seeds.mldsa65));
  return {
    sk: { ed25519: ed.secretKey, mldsa65: pq.secretKey },
    pk: { ed25519: ed.publicKey, mldsa65: pq.publicKey },
  };
}

export function generateHybridKeys(): { sk: HybridSecretKeys; pk: HybridPublicKeys } {
  return hybridKeysFromSeeds(generateHybridSeeds());
}

/** Public keys as base64url, the form bound into a slip's `sub`. */
export function publicKeysToB64u(pk: HybridPublicKeys): HolderKeys {
  return { ed25519: toB64u(pk.ed25519), mldsa65: toB64u(pk.mldsa65) };
}

/** Sign `msg` with both algorithms. Signatures are base64url. */
export function hybridSign(msg: Uint8Array, sk: HybridSecretKeys): Seal {
  return {
    ed25519: toB64u(ed25519.sign(msg, sk.ed25519)),
    mldsa65: toB64u(ml_dsa65.sign(msg, sk.mldsa65)),
  };
}

function decode(v: Uint8Array | string | undefined, len: number): Uint8Array | null {
  if (v === undefined || v === null) return null;
  let bytes: Uint8Array;
  if (typeof v === "string") {
    if (!/^[A-Za-z0-9_-]*$/.test(v)) return null;
    try { bytes = fromB64u(v); } catch { return null; }
  } else if (v instanceof Uint8Array) {
    bytes = v;
  } else {
    return null;
  }
  return bytes.length === len ? bytes : null;
}

/**
 * True only if BOTH the Ed25519 and the ML-DSA-65 signature verify.
 * Missing, malformed or wrong-length signatures or keys return false; never throws.
 * `pk` may be raw bytes or the base64url `HolderKeys` form (legacy keys without
 * `mldsa65` always fail here).
 */
export function hybridVerify(msg: Uint8Array, seal: Seal, pk: HybridPublicKeys | HolderKeys): boolean {
  try {
    if (!(msg instanceof Uint8Array) || !seal || !pk) return false;
    const edSig = decode(seal.ed25519, LENGTHS.ed25519.signature);
    const pqSig = decode(seal.mldsa65, LENGTHS.mldsa65.signature);
    const edPk = decode(pk.ed25519, LENGTHS.ed25519.publicKey);
    const pqPk = decode(pk.mldsa65, LENGTHS.mldsa65.publicKey);
    if (!edSig || !pqSig || !edPk || !pqPk) return false;
    // zip215: false = strict RFC 8032 checks (no non-canonical encodings).
    const edOk = ed25519.verify(edSig, msg, edPk, { zip215: false });
    const pqOk = ml_dsa65.verify(pqSig, msg, pqPk);
    return edOk === true && pqOk === true;
  } catch {
    return false;
  }
}

/**
 * Per-algorithm result, for display only (SlipCard shows each seal). Decisions must use
 * `valid` (= both pass), which is exactly hybridVerify's answer. Never throws.
 */
export function hybridVerifyDetailed(
  msg: Uint8Array,
  seal: Seal,
  pk: HybridPublicKeys | HolderKeys,
): { ed25519: boolean; mldsa65: boolean; valid: boolean } {
  let edOk = false;
  let pqOk = false;
  try {
    const edSig = decode(seal?.ed25519, LENGTHS.ed25519.signature);
    const edPk = decode(pk?.ed25519, LENGTHS.ed25519.publicKey);
    edOk = !!edSig && !!edPk && ed25519.verify(edSig, msg, edPk, { zip215: false }) === true;
  } catch {
    edOk = false;
  }
  try {
    const pqSig = decode(seal?.mldsa65, LENGTHS.mldsa65.signature);
    const pqPk = decode(pk?.mldsa65, LENGTHS.mldsa65.publicKey);
    pqOk = !!pqSig && !!pqPk && ml_dsa65.verify(pqSig, msg, pqPk) === true;
  } catch {
    pqOk = false;
  }
  return { ed25519: edOk, mldsa65: pqOk, valid: edOk && pqOk && hybridVerify(msg, seal, pk) };
}
