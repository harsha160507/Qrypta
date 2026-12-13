// Wallet side: pick disclosures and add the hybrid holder-binding proof (§7.2).
import type { Presentation, Slip } from "@/lib/types/slip";

export async function buildPresentation(_slip: Slip, _chosen: string[], _nonce: string, _verifierId: string): Promise<Presentation> {
  throw new Error("TODO: sign nonce+verifierId with Ed25519 + ML-DSA-65 holder keys");
}
