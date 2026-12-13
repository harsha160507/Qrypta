// Demo verifiers (mock gig platforms). Shared by the /verify page and POST /api/sessions:
// a session may only name a verifier from this list, and its category (used by the fraud
// rules in phase 6) comes from here, never from the request body. Pure, client-safe.
import type { VerifierCategory } from "@/lib/fraud/rules";
import type { RequestedSlip } from "@/lib/types/slip";

export interface DemoVerifier {
  id: string;
  name: string;
  category: VerifierCategory;
  /** What this verifier asks for by default (the /verify page preset). */
  request: RequestedSlip[];
}

export const DEMO_VERIFIERS: readonly DemoVerifier[] = [
  {
    // Demo step 2: a delivery app asks for exactly two facts.
    id: "swiftdrop-delivery",
    name: "SwiftDrop (delivery app)",
    category: "delivery",
    request: [
      { type: "AgeOver18", claims: ["ageOver18"] },
      { type: "DrivingLicenceValid", claims: ["licenceValid"] },
    ],
  },
  {
    id: "cityride-rides",
    name: "CityRide (ride hailing)",
    category: "ride_hailing",
    request: [
      { type: "IdentityVerified", claims: ["identityVerified", "name"] },
      { type: "DrivingLicenceValid", claims: ["licenceValid", "vehicleClass"] },
    ],
  },
  {
    id: "homefix-services",
    name: "HomeFix (home services)",
    category: "home_services",
    request: [
      { type: "IdentityVerified", claims: ["identityVerified"] },
      { type: "BankAccountVerified", claims: ["accountVerified"] },
    ],
  },
];

export function getVerifier(id: unknown): DemoVerifier | undefined {
  return typeof id === "string" ? DEMO_VERIFIERS.find((v) => v.id === id) : undefined;
}
