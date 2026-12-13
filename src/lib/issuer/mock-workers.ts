import "server-only";
// Mock KYC records the bank holds after its one-time KYC (demo data, fictional).
// Raw values live only here: they go into the holder's disclosures and are never
// written to Supabase. Aadhaar is kept masked to the last 4 digits; the bank account
// is masked as well.
import { sha256 } from "@noble/hashes/sha2.js";
import { DEMO_BANK_LOGIN } from "@/lib/bank/demo-login";
import { utf8 } from "@/lib/crypto/encoding";
import type { IssuableType } from "@/lib/slips/issue-request";

export interface MockWorker {
  id: string;
  displayName: string;
  city: string;
  /** Mock net-banking login (demo only). */
  login: { username: string; password: string };
  /** Claim name -> value, per slip type. Each claim becomes one disclosure. */
  claims: Record<IssuableType, Record<string, unknown>>;
}

const WORKERS: readonly MockWorker[] = [
  {
    id: "ravi",
    displayName: "Ravi Kumar",
    city: "Pune",
    login: DEMO_BANK_LOGIN,
    claims: {
      AgeOver18: { ageOver18: true },
      DrivingLicenceValid: {
        licenceValid: true,
        vehicleClass: "MCWG",
        validUntil: "2034-05-31",
        issuingState: "MH",
      },
      IdentityVerified: {
        identityVerified: true,
        name: "Ravi Kumar",
        aadhaarMasked: "XXXX XXXX 4417",
        kycDate: "2026-11-28",
      },
      BankAccountVerified: {
        accountVerified: true,
        account: "XXXX4821",
        accountType: "savings",
        nameMatch: true,
      },
    },
  },
];

/** Workers for the issuer page picker: id and display name only. */
export function listWorkers(): { id: string; displayName: string; city: string }[] {
  return WORKERS.map(({ id, displayName, city }) => ({ id, displayName, city }));
}

export function getWorker(id: string): MockWorker | undefined {
  return WORKERS.find((w) => w.id === id);
}

/** Constant-time check of the mock bank login. Returns the worker id or null. */
export function checkBankLogin(username: unknown, password: unknown): string | null {
  if (typeof username !== "string" || typeof password !== "string") return null;
  if (username.length > 64 || password.length > 128) return null;
  const given = sha256(utf8(`${username}\u0000${password}`));
  let match: string | null = null;
  for (const w of WORKERS) {
    const want = sha256(utf8(`${w.login.username}\u0000${w.login.password}`));
    let diff = 0;
    for (let i = 0; i < want.length; i++) diff |= want[i] ^ given[i];
    if (diff === 0) match = w.id;
  }
  return match;
}
