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

/**
 * One slip type a verifier asks for, and exactly which of its claims (disclosure names).
 * `claims` must all be disclosed; `optional` ones may be (the holder decides, e.g. exact
 * income amounts after a second approval). Anything in neither list is refused.
 */
export interface RequestedSlip {
  type: ClaimType;
  claims: string[];
  optional?: string[];
}

/** What GET /v/{sessionId} returns to the wallet. Nothing personal: the request only. */
export interface PresentationRequest {
  v: 1;
  sessionId: string;
  nonce: string; // base64url, 32 random bytes, single use
  verifierId: string;
  verifierName: string;
  verifierCategory: string;
  required: RequestedSlip[];
  expiresAt: number; // ms since epoch
}

/** One slip as presented: the signed body, both issuer seals, only the chosen disclosures. */
export interface SlipPresentation {
  body: SlipBody;
  seal: Seal;
  disclosures: string[];
}

/**
 * What the wallet POSTs to /v/{sessionId}. One hybrid holder proof covers every slip
 * (all slips must share the same `sub`); its exact bytes are in presentation/message.ts.
 * The verifier rebuilds that message from its own session record, so the echoed
 * sessionId/nonce/verifierId are only compared, never trusted.
 */
export interface Presentation {
  v: 1;
  sessionId: string;
  nonce: string;
  verifierId: string;
  slips: SlipPresentation[];
  holderProof: Seal;
}

export type VerifyResult = "valid" | "failed_seal" | "revoked" | "expired" | "bad_holder_proof" | "bad_disclosure";
