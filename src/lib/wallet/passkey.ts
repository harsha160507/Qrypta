"use client";
// Wallet unlock: WebAuthn passkey + PRF extension; PBKDF2 PIN fallback (§7.1b).
export async function unlockWithPasskey(): Promise<CryptoKey> {
  throw new Error("TODO: @simplewebauthn/browser with prf extension -> HKDF -> AES-GCM key");
}
export async function unlockWithPin(_pin: string): Promise<CryptoKey> {
  throw new Error("TODO: PBKDF2 -> AES-GCM key");
}
