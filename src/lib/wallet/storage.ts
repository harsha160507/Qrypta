// Wallet storage (§3, §7.1b): a tiny key-value interface, backed by IndexedDB via
// idb-keyval in the browser and by a Map in tests.
//
// What IndexedDB holds (database "qrypta-wallet", store "kv"):
//   "meta"            plaintext: version, PBKDF2 salt + iterations, passkey credential id,
//                     PRF/HKDF salts, and the DEK wrapped (AES-GCM) once per unlock method
//   "holder:ed25519"  the non-extractable WebCrypto Ed25519 private key (CryptoKey handle;
//                     the browser never exposes its bytes)
//   "holder:secret"   Sealed: ML-DSA-65 secret key + both holder public keys
//   "slip:<random>"   Sealed: one whole slip (body, seal, disclosures) per record
//   "holder:legacy-ed25519"  (phase 7 demo) non-extractable Ed25519 key of the OLD classical
//                     wallet, which signs upgrade requests for legacy slips
//   "holder:legacy"   Sealed: that legacy key's public key
// Record names are random, not slip ids, so even the slip id stays encrypted.
import type { Sealed } from "./crypto";

export interface KV {
  get<T = unknown>(key: string): Promise<T | undefined>;
  set(key: string, value: unknown): Promise<void>;
  del(key: string): Promise<void>;
  keys(): Promise<string[]>;
}

export const META_KEY = "meta";
export const HOLDER_ED25519_KEY = "holder:ed25519";
export const HOLDER_SECRET_KEY = "holder:secret";
export const SLIP_PREFIX = "slip:";
export const LEGACY_ED25519_KEY = "holder:legacy-ed25519";
export const LEGACY_PUBLIC_KEY = "holder:legacy";

export interface WalletMeta {
  v: 1;
  createdAt: number;
  pin: { salt: Uint8Array; iterations: number; wrappedDek: Sealed };
  passkey?: {
    /** WebAuthn credential id (rawId), base64url. */
    credentialId: string;
    /** PRF eval input sent to the authenticator. */
    prfSalt: Uint8Array;
    /** HKDF salt for PRF output -> KEK. */
    hkdfSalt: Uint8Array;
    wrappedDek: Sealed;
  };
}

/** In-memory KV for tests. Values are structured-cloned, like IndexedDB does. */
export function memoryKV(): KV & { dump(): Map<string, unknown> } {
  const m = new Map<string, unknown>();
  const clone = <T,>(v: T): T => {
    try {
      return structuredClone(v);
    } catch {
      return v; // CryptoKey cloning is not supported everywhere outside browsers
    }
  };
  return {
    async get<T>(k: string) { return clone(m.get(k)) as T | undefined; },
    async set(k, v) { m.set(k, clone(v)); },
    async del(k) { m.delete(k); },
    async keys() { return [...m.keys()]; },
    dump: () => m,
  };
}

let idb: KV | null = null;

/** The browser's IndexedDB-backed store. Loaded lazily so server rendering never touches IndexedDB. */
export async function browserKV(): Promise<KV> {
  if (idb) return idb;
  if (typeof indexedDB === "undefined") throw new Error("IndexedDB is unavailable in this browser");
  const { createStore, get, set, del, keys } = await import("idb-keyval");
  const store = createStore("qrypta-wallet", "kv");
  idb = {
    get: <T,>(k: string) => get<T>(k, store),
    set: (k, v) => set(k, v, store),
    del: (k) => del(k, store),
    keys: async () => (await keys(store)).map(String),
  };
  return idb;
}
