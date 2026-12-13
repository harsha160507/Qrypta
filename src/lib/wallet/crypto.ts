// Wallet encryption primitives (§7.1b), WebCrypto only, so they run unchanged in the
// browser and in Node tests. No React, no IndexedDB, no server imports.
//
// Key hierarchy: a random 256-bit data key (DEK) encrypts every record. The DEK is
// stored only wrapped (AES-GCM) under a key-encryption key (KEK) per unlock method:
//   PIN     -> PBKDF2-SHA-256 (600,000 iterations, random 16-byte salt) -> KEK
//   passkey -> WebAuthn PRF output (32 bytes) -> HKDF-SHA-256 (random salt) -> KEK
// A wrong PIN or PRF output fails the AES-GCM tag check: it never yields a wrong key.

/** OWASP 2023 recommendation for PBKDF2-HMAC-SHA-256. */
export const PBKDF2_ITERATIONS = 600_000;
export const MIN_PIN_LENGTH = 6;
const HKDF_INFO = "qrypta-wallet/v1/prf-kek";

/** AES-GCM ciphertext record as stored in IndexedDB. `ct` includes the 16-byte tag. */
export interface Sealed {
  v: 1;
  iv: Uint8Array; // 12 random bytes, fresh per encryption
  ct: Uint8Array;
}

/** Thrown when a ciphertext does not authenticate: wrong PIN, wrong passkey, or tampering. */
export class DecryptError extends Error {
  constructor(message = "could not decrypt: wrong PIN or passkey, or the data was changed") {
    super(message);
    this.name = "DecryptError";
  }
}

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto is unavailable (the wallet needs a secure https:// page)");
  return s;
};

/** Copy into a fresh ArrayBuffer-backed array (WebCrypto's BufferSource type). */
export function buf(u: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(u);
}

export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

const enc = (s: string) => new TextEncoder().encode(s);

/** Normalise and check a PIN / passphrase. Throws a user-facing message if too short. */
export function normalisePin(pin: string): string {
  const p = pin.normalize("NFKC");
  if ([...p].length < MIN_PIN_LENGTH) throw new Error(`PIN must be at least ${MIN_PIN_LENGTH} characters`);
  return p;
}

export async function kekFromPin(pin: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  if (!Number.isInteger(iterations) || iterations < 1) throw new Error("invalid PBKDF2 iteration count");
  const base = await subtle().importKey("raw", enc(normalisePin(pin)), "PBKDF2", false, ["deriveKey"]);
  return subtle().deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: buf(salt), iterations },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function kekFromPrf(prfOutput: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  if (prfOutput.length < 32) throw new Error("PRF output too short");
  const base = await subtle().importKey("raw", buf(prfOutput), "HKDF", false, ["deriveKey"]);
  return subtle().deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: buf(salt), info: enc(HKDF_INFO) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Import raw DEK bytes as a NON-extractable AES-GCM key. */
export async function importDek(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error("data key must be 32 bytes");
  return subtle().importKey("raw", buf(raw), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

/**
 * Encrypt with a fresh random IV. `aad` names what the record is (e.g. "slip:<rid>"),
 * so a ciphertext copied to another record name fails to decrypt.
 */
export async function seal(key: CryptoKey, plaintext: Uint8Array, aad: string): Promise<Sealed> {
  const iv = randomBytes(12);
  const ct = await subtle().encrypt({ name: "AES-GCM", iv, additionalData: enc(`qrypta-wallet/v1/${aad}`) }, key, buf(plaintext));
  return { v: 1, iv, ct: new Uint8Array(ct) };
}

export async function open(key: CryptoKey, sealed: Sealed, aad: string): Promise<Uint8Array> {
  if (!isSealed(sealed)) throw new DecryptError("stored record is malformed");
  try {
    const pt = await subtle().decrypt(
      { name: "AES-GCM", iv: buf(sealed.iv), additionalData: enc(`qrypta-wallet/v1/${aad}`) },
      key,
      buf(sealed.ct),
    );
    return new Uint8Array(pt);
  } catch {
    throw new DecryptError();
  }
}

export async function sealJson(key: CryptoKey, value: unknown, aad: string): Promise<Sealed> {
  return seal(key, enc(JSON.stringify(value)), aad);
}

export async function openJson<T>(key: CryptoKey, sealed: Sealed, aad: string): Promise<T> {
  const pt = await open(key, sealed, aad);
  try {
    return JSON.parse(new TextDecoder().decode(pt)) as T;
  } finally {
    pt.fill(0);
  }
}

export function isSealed(v: unknown): v is Sealed {
  if (typeof v !== "object" || v === null) return false;
  const s = v as Partial<Sealed>;
  return s.v === 1 && s.iv instanceof Uint8Array && s.iv.length === 12 && s.ct instanceof Uint8Array && s.ct.length >= 16;
}
