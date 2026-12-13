// Build and double-seal a slip on the issuer side (§7.1). Server only.
import type { ClaimType, HolderKeys, Slip } from "@/lib/types/slip";

export async function issueSlip(_args: {
  type: ClaimType;
  holder: HolderKeys;
  claims: Record<string, unknown>;
  ttlSeconds: number;
}): Promise<Slip> {
  throw new Error("TODO: disclosures -> _sd, allocate status index, canonicalize, hybridSign");
}
