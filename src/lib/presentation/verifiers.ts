// Demo verifiers (mock gig platforms). Shared by the /verify page and POST /api/sessions:
// a session may only name a verifier from this list, and its category (used by the fraud
// rules in phase 6) comes from here, never from the request body. Pure, client-safe.
import type { VerifierCategory } from "@/lib/fraud/rules";
import { fyOfMonth, incomeClaimNames, lastCompletedMonth } from "@/lib/slips/income";
import type { RequestedSlip } from "@/lib/types/slip";

/**
 * The FY whose income a lender asks about: that of the last completed month (the same FY
 * the bank issues income slips for). Fixed when the module loads.
 */
export const LENDER_FY = fyOfMonth(lastCompletedMonth(new Date()));
const income = incomeClaimNames(LENDER_FY);

export interface DemoVerifier {
  id: string;
  name: string;
  category: VerifierCategory;
  /** What this verifier asks for by default (the /verify page preset). */
  request: RequestedSlip[];
  /**
   * Registered site city for in-person checks (fraud log geoHint, source "verifier_site").
   * Online-only verifiers have none: they send no location at all.
   */
  site?: string;
  /** Not offered on the /verify page (the stacking demo's mock lenders). */
  hidden?: true;
}

/** The stacking demo's online lenders (critical loan stacking needs 15 distinct ones). */
export const MOCK_LENDER_COUNT = 15;

export const DEMO_VERIFIERS: readonly DemoVerifier[] = [
  {
    // Demo step 2: a delivery app asks for exactly two facts.
    id: "swiftdrop-delivery",
    site: "Pune",
    name: "SwiftDrop (delivery app)",
    category: "delivery",
    request: [
      { type: "AgeOver18", claims: ["ageOver18"] },
      { type: "DrivingLicenceValid", claims: ["licenceValid"] },
    ],
  },
  {
    id: "cityride-rides",
    site: "Pune",
    name: "CityRide (ride hailing)",
    category: "ride_hailing",
    request: [
      { type: "IdentityVerified", claims: ["identityVerified", "name"] },
      { type: "DrivingLicenceValid", claims: ["licenceValid", "vehicleClass"] },
    ],
  },
  {
    // Demo step 3: a lender asks for the FY income record. Month bands are optional facts
    // (the slip covers April..coversThrough, so later months do not exist yet) that the
    // wallet shares by default; exact amounts are optional facts the wallet shares only
    // after a second approval tap.
    id: "quickcash-lending",
    name: "QuickCash (instant loans)",
    category: "lending",
    request: [{ type: "IncomeRecordFY", claims: income.base, optional: [...income.bands, ...income.amounts] }],
  },
  {
    id: "homefix-services",
    site: "Pune",
    name: "HomeFix (home services)",
    category: "home_services",
    request: [
      { type: "IdentityVerified", claims: ["identityVerified"] },
      { type: "BankAccountVerified", claims: ["accountVerified"] },
    ],
  },
  ...mockLenders(),
];

/** Verifiers the /verify page offers (the mock lenders are for scripts/demo-stacking.ts). */
export const LISTED_VERIFIERS: readonly DemoVerifier[] = DEMO_VERIFIERS.filter((v) => !v.hidden);

/**
 * Demo step 0: fifteen online lending apps that each ask only "identity verified". One stolen
 * slip shown at all of them within the hour is loan stacking (critical at 15). Online, so no
 * site location.
 */
function mockLenders(): DemoVerifier[] {
  return Array.from({ length: MOCK_LENDER_COUNT }, (_, i) => {
    const n = String(i + 1).padStart(2, "0");
    return {
      id: `mocklender-${n}`,
      name: `Mock lender ${n} (demo)`,
      category: "lending" as const,
      hidden: true as const,
      request: [{ type: "IdentityVerified" as const, claims: ["identityVerified"] }],
    };
  });
}

export function getVerifier(id: unknown): DemoVerifier | undefined {
  return typeof id === "string" ? DEMO_VERIFIERS.find((v) => v.id === id) : undefined;
}
