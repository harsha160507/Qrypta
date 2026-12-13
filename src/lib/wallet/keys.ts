"use client";
// Holder keys (§7.1b): Ed25519 as non-extractable WebCrypto key,
// ML-DSA-65 via @noble/post-quantum, stored encrypted.
export async function ensureHolderKeys(_unlockKey: CryptoKey): Promise<{ ed25519Pk: string; mldsa65Pk: string }> {
  throw new Error("TODO");
}
