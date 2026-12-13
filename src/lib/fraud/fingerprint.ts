// slipFingerprint = HMAC-SHA-256(slipId) under a key only member verifiers hold (§7.5).
// The operator sees only the fingerprint, never the slip id, and the issuer (which knows
// slip ids) cannot compute it without the key. Pure: the key is passed in (server code
// reads it from FRAUD_FINGERPRINT_KEY in fraud/server.ts; issuer code never touches it).
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";

export const MIN_FINGERPRINT_KEY_BYTES = 32;

/** base64url(HMAC-SHA-256(key, utf8(slipId))), 43 characters. */
export function slipFingerprint(slipId: string, key: Uint8Array): string {
  if (key.length < MIN_FINGERPRINT_KEY_BYTES) throw new Error(`fingerprint key must be at least ${MIN_FINGERPRINT_KEY_BYTES} bytes`);
  return toB64u(hmac(sha256, key, utf8(slipId)));
}

/** Decode FRAUD_FINGERPRINT_KEY (base64url, >= 32 bytes). Throws with a clear message. */
export function parseFingerprintKey(value: string | undefined): Uint8Array {
  if (!value) throw new Error("FRAUD_FINGERPRINT_KEY is not set");
  let key: Uint8Array;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(value.trim())) throw new Error();
    key = fromB64u(value.trim());
  } catch {
    throw new Error("FRAUD_FINGERPRINT_KEY must be base64url");
  }
  if (key.length < MIN_FINGERPRINT_KEY_BYTES) throw new Error(`FRAUD_FINGERPRINT_KEY must be at least ${MIN_FINGERPRINT_KEY_BYTES} bytes`);
  return key;
}

/** Fingerprints are base64url SHA-256 outputs: exactly 43 characters. */
export const FINGERPRINT_RE = /^[A-Za-z0-9_-]{43}$/;
