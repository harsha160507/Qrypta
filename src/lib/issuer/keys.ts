import "server-only";
// Loads the issuer's Ed25519 + ML-DSA-65 secret keys from env. Never reaches the browser.
// Format (written by `npm run keys:issuer`): ISSUER_ED25519_SK and ISSUER_MLDSA65_SK are
// 32-byte seeds, base64url. Phase 2: fromB64u each, then hybridKeysFromSeeds() from
// src/lib/crypto/hybrid.ts gives { sk, pk }.
export function issuerSecretKeys() {
  throw new Error("TODO (phase 2): hybridKeysFromSeeds(ISSUER_ED25519_SK, ISSUER_MLDSA65_SK)");
}
