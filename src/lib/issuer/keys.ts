import "server-only";
// Loads the issuer's Ed25519 + ML-DSA-65 keys from env. Never reaches the browser.
// Format (written by `npm run keys:issuer`): ISSUER_ED25519_SK and ISSUER_MLDSA65_SK are
// 32-byte seeds, base64url; hybridKeysFromSeeds() derives both key pairs from them.
import { hybridKeysFromSeeds, publicKeysToB64u, SEED_LENGTH, type HybridSecretKeys } from "@/lib/crypto/hybrid";
import { fromB64u } from "@/lib/crypto/encoding";
import { HYBRID_ALG, type HolderKeys, type SealAlg } from "@/lib/types/slip";

export interface IssuerKeys {
  id: string;
  sk: HybridSecretKeys;
  /** Public keys, base64url, as served by GET /api/issuer/keys. */
  publicKeys: Required<HolderKeys>;
}

export interface IssuerPublicInfo {
  issuer: string;
  alg: SealAlg;
  keys: Required<HolderKeys>;
}

type Env = Record<string, string | undefined>;

function seedFromEnv(env: Env, name: string): Uint8Array {
  const raw = env[name]?.trim();
  if (!raw) throw new Error(`${name} is not set (run \`npm run keys:issuer\` and paste the output into .env.local)`);
  if (!/^[A-Za-z0-9_-]+$/.test(raw)) throw new Error(`${name} must be base64url`);
  let bytes: Uint8Array;
  try {
    bytes = fromB64u(raw);
  } catch {
    throw new Error(`${name} must be base64url`);
  }
  if (bytes.length !== SEED_LENGTH) throw new Error(`${name} must decode to a ${SEED_LENGTH}-byte seed`);
  return bytes;
}

/** Derive the issuer key pairs from an env record. Pure apart from reading `env`; errors never echo secret values. */
export function loadIssuerKeys(env: Env): IssuerKeys {
  const id = env.ISSUER_ID?.trim();
  if (!id) throw new Error("ISSUER_ID is not set");
  const { sk, pk } = hybridKeysFromSeeds({
    ed25519: seedFromEnv(env, "ISSUER_ED25519_SK"),
    mldsa65: seedFromEnv(env, "ISSUER_MLDSA65_SK"),
  });
  return { id, sk, publicKeys: publicKeysToB64u(pk) as Required<HolderKeys> };
}

let cached: IssuerKeys | null = null;

/** Issuer keys from process.env, derived once per server process. */
export function issuerKeys(): IssuerKeys {
  if (!cached) cached = loadIssuerKeys(process.env);
  return cached;
}

/** Secret keys for signing slips. */
export function issuerSecretKeys(): HybridSecretKeys {
  return issuerKeys().sk;
}

/** Issuer id and public keys only: safe to send to verifiers. */
export function issuerPublicInfo(): IssuerPublicInfo {
  const k = issuerKeys();
  return { issuer: k.id, alg: HYBRID_ALG, keys: { ...k.publicKeys } };
}
