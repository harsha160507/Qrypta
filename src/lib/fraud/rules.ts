// Explainable fraud rules (§7.4). Score >= 70 raises a red alert.

export type VerifierCategory = "lending" | "delivery" | "ride_hailing" | "home_services" | "insurance" | "other";
export type GeoSource = "verifier_site" | "device_gps" | "ip";

export interface VerificationEvent {
  slipFingerprint: string;
  verifierId: string;
  verifierCategory: VerifierCategory;
  result: "valid" | "failed_seal" | "revoked" | "expired";
  geoHint?: string;
  geoSource?: GeoSource;
  viaVpn?: boolean;
  issuedAt?: number;
  timestamp: number;
}

export interface RuleHit { rule: string; score: number; detail: string }

export const ALERT_THRESHOLD = 70;

export const RULES = {
  loanStacking:      { windowMin: 60, warnAt: 5, criticalAt: 15, warn: 40, critical: 80 },
  revokedReplay:     { score: 100 },
  impossibleTravel:  { km: 300, windowMin: 30, score: { ip: 10, device_gps: 30, verifier_site: 30 } },
  networkMasking:    { score: 15 },
  freshSlipBurst:    { windowMin: 10, verifiers: 3, score: 20 },
  failedSealProbing: { score: 30 },
} as const;

/** Score a new event against recent events for the same fingerprint. */
export function scoreEvent(_event: VerificationEvent, _history: VerificationEvent[]): { score: number; hits: RuleHit[] } {
  throw new Error("TODO: apply each rule in RULES");
}
