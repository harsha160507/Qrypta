// Shared slip types used by issuer, wallet and verifier (see docs/details.md §7.1).

export type SealAlg = "Ed25519+ML-DSA-65" | "Ed25519";
/** The `alg` of every slip issued with the double seal. */
export const HYBRID_ALG = "Ed25519+ML-DSA-65" as const satisfies SealAlg;

export type ClaimType =
  | "IdentityVerified"
  | "AgeOver18"
  | "IncomeRecordFY"
  | "BankAccountVerified"
  | "CityPin"
  | "DrivingLicenceValid"
  | "BackgroundCheckPassed";

/** Hybrid holder public keys, bound into the slip's `sub`. Base64url. */
export interface HolderKeys {
  ed25519: string;
  mldsa65?: string; // absent only on legacy classical-only slips
}

export interface StatusRef {
  list: string;  // status list id
  index: number; // bit position
}

/** The canonical body that the issuer signs twice. */
export interface SlipBody {
  iss: string;
  sub: HolderKeys;
  iat: number;
  exp: number;
  type: ClaimType;
  status: StatusRef;
  _sd: string[]; // SHA-256 hashes of disclosures, base64url
  alg: SealAlg;
}

export interface Seal {
  ed25519: string;  // base64url signature
  mldsa65?: string; // base64url signature (missing on legacy slips)
}

/** Disclosure = [salt, name, value], serialized as base64url JSON. */
export type Disclosure = [salt: string, name: string, value: unknown];

export interface Slip {
  id: string;
  body: SlipBody;
  seal: Seal;
  disclosures: string[]; // encoded disclosures held by the wallet
}

export interface Presentation {
  body: SlipBody;
  seal: Seal;
  disclosures: string[]; // only the chosen ones
  holderProof: { nonce: string; verifierId: string; sig: Seal };
}

export type VerifyResult = "valid" | "failed_seal" | "revoked" | "expired" | "bad_holder_proof" | "bad_disclosure";
