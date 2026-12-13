import "server-only";
// Mock KYC records the bank holds after its one-time KYC (demo data, fictional).
// Raw values live only here: they go into the holder's disclosures and are never
// written to Supabase. Aadhaar is kept masked to the last 4 digits; the bank account
// is masked as well.
import type { IssuableType } from "@/lib/slips/issue-request";

export interface MockWorker {
  id: string;
  displayName: string;
  city: string;
  /** Claim name -> value, per slip type. Each claim becomes one disclosure. */
  claims: Record<IssuableType, Record<string, unknown>>;
}

const WORKERS: readonly MockWorker[] = [
  {
    id: "ravi",
    displayName: "Ravi Kumar",
    city: "Pune",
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
