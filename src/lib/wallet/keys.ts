// Holder keys (§7.1b): hybrid, like the issuer seal.
//   Ed25519   WebCrypto key pair generated NON-extractable: the private key is a CryptoKey
//             handle stored in IndexedDB as is; its bytes never reach JavaScript.
//   ML-DSA-65 @noble/post-quantum (no browser support yet); secret key stored only
//             encrypted with the wallet data key.
// holderSign() returns a Seal that hybridVerify() in crypto/hybrid.ts accepts.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { fromB64u, toB64u } from "@/lib/crypto/encoding";
import type { HolderKeys, Seal } from "@/lib/types/slip";
import { buf, randomBytes } from "./crypto";

export interface HolderSigner {
  publicKeys: Required<HolderKeys>;
  /** Sign with both keys. Valid only if both halves verify (hybridVerify). */
  sign(msg: Uint8Array): Promise<Seal>;
  /** Overwrite the ML-DSA secret key in memory (on lock). */
  wipe(): void;
}

/** What the wallet persists: the CryptoKey handle plain, the rest encrypted by the caller. */
export interface NewHolderKeys {
  ed25519Private: CryptoKey;
  secret: HolderSecret;
}

/** Encrypted at rest as one record ("holder:secret"). */
export interface HolderSecret {
  mldsa65Sk: string; // base64url, 4,032 bytes
  publicKeys: Required<HolderKeys>;
}

export class Ed25519UnsupportedError extends Error {
  constructor() {
    super("This browser has no WebCrypto Ed25519 support. Update to a current Chrome, Safari or Firefox.");
    this.name = "Ed25519UnsupportedError";
  }
}

export async function generateHolderKeys(): Promise<NewHolderKeys> {
  let pair: CryptoKeyPair;
  try {
    pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
  } catch {
    throw new Ed25519UnsupportedError();
  }
  if (pair.privateKey.extractable) throw new Error("Ed25519 private key must be non-extractable");
  // Public keys are always exportable, even when the pair is generated non-extractable.
  const edPk = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const pq = ml_dsa65.keygen(randomBytes(32));
  return {
    ed25519Private: pair.privateKey,
    secret: {
      mldsa65Sk: toB64u(pq.secretKey),
      publicKeys: { ed25519: toB64u(edPk), mldsa65: toB64u(pq.publicKey) },
    },
  };
}

/** Sign with the WebCrypto Ed25519 key and the noble ML-DSA-65 key. */
export async function holderSign(msg: Uint8Array, edPrivate: CryptoKey, mldsaSk: Uint8Array): Promise<Seal> {
  const edSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edPrivate, buf(msg)));
  return { ed25519: toB64u(edSig), mldsa65: toB64u(ml_dsa65.sign(msg, mldsaSk)) };
}

/**
 * Build a signer from the stored handle and the decrypted secret. Checks that the
 * Ed25519 handle matches the (authenticated) public key, so a swapped CryptoKey in
 * IndexedDB is caught at unlock rather than at the verifier.
 */
export async function holderSigner(edPrivate: CryptoKey, secret: HolderSecret): Promise<HolderSigner> {
  const mldsaSk = fromB64u(secret.mldsa65Sk);
  const probe = randomBytes(32);
  const edSig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edPrivate, probe));
  if (!ed25519.verify(edSig, probe, fromB64u(secret.publicKeys.ed25519), { zip215: false })) {
    mldsaSk.fill(0);
    throw new Error("stored Ed25519 key does not match the wallet's public key");
  }
  const publicKeys = { ...secret.publicKeys };
  let wiped = false;
  return {
    publicKeys,
    sign: async (msg) => {
      if (wiped) throw new Error("wallet is locked");
      return holderSign(msg, edPrivate, mldsaSk);
    },
    wipe: () => {
      wiped = true;
      mldsaSk.fill(0);
    },
  };
}

/**
 * Phase 7 demo: the OLD wallet's classical holder key (Ed25519 only, WebCrypto, non-extractable).
 * Legacy slips are bound to it; it only ever signs upgrade requests (reissue/message.ts).
 */
export interface LegacySigner {
  publicKey: string; // base64url, 32 bytes
  /** Ed25519 signature, base64url. */
  sign(msg: Uint8Array): Promise<string>;
}

export async function generateLegacyKey(): Promise<{ privateKey: CryptoKey; publicKey: string }> {
  let pair: CryptoKeyPair;
  try {
    pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
  } catch {
    throw new Ed25519UnsupportedError();
  }
  if (pair.privateKey.extractable) throw new Error("Ed25519 private key must be non-extractable");
  return { privateKey: pair.privateKey, publicKey: toB64u(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))) };
}

/** Signer over a stored legacy key; checks the handle matches the (authenticated) public key. */
export async function legacySigner(edPrivate: CryptoKey, publicKey: string): Promise<LegacySigner> {
  const probe = randomBytes(32);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edPrivate, probe));
  if (!ed25519.verify(sig, probe, fromB64u(publicKey), { zip215: false })) throw new Error("stored legacy key does not match its public key");
  return {
    publicKey,
    sign: async (msg) => toB64u(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, edPrivate, buf(msg)))),
  };
}
