import "server-only";
// Loads the issuer's Ed25519 + ML-DSA-65 secret keys from env. Never reaches the browser.
export function issuerSecretKeys() {
  throw new Error("TODO: decode ISSUER_ED25519_SK / ISSUER_MLDSA65_SK");
}
