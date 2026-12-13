// Verifier side (§7.3): both issuer seals, disclosure hashes, exp, nonce,
// both holder signatures, status bit. Then log a fraud event.
import type { Presentation, VerifyResult } from "@/lib/types/slip";

export async function verifyPresentation(_p: Presentation, _expectedNonce: string, _verifierId: string): Promise<{
  result: VerifyResult;
  claims: Record<string, unknown>;
}> {
  throw new Error("TODO");
}
