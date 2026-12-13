// Explainable fraud rules (§7.4). Score >= 70 raises a red alert. Pure: no I/O, no secrets,
// so it runs the same in tests, on the server and (if ever wanted) in a verifier's own code.
//
// Every rule looks only at events for ONE slip fingerprint (the caller passes that slip's
// recent history). No names, claim values or slip ids are involved.
import { distanceKm } from "./geo";

export type VerifierCategory = "lending" | "delivery" | "ride_hailing" | "home_services" | "insurance" | "other";
export const VERIFIER_CATEGORIES: readonly VerifierCategory[] = ["lending", "delivery", "ride_hailing", "home_services", "insurance", "other"];

/** Where a location hint came from, strongest first. */
export type GeoSource = "verifier_site" | "device_gps" | "ip";
export const GEO_SOURCES: readonly GeoSource[] = ["verifier_site", "device_gps", "ip"];

/**
 * One slip's outcome in one verification. The presentation verdicts, plus:
 * - "rejected": the presentation failed on ANOTHER slip (e.g. its partner was revoked);
 * - "error": the verifier could not finish (status list unreachable, internal error).
 */
export type EventResult =
  | "valid"
  | "failed_seal"
  | "revoked"
  | "expired"
  | "bad_holder_proof"
  | "bad_disclosure"
  | "rejected"
  | "error";
export const EVENT_RESULTS: readonly EventResult[] = ["valid", "failed_seal", "revoked", "expired", "bad_holder_proof", "bad_disclosure", "rejected", "error"];

export interface VerificationEvent {
  /** Store row id, when it came from the store. */
  id?: number;
  slipFingerprint: string;
  verifierId: string;
  verifierCategory: VerifierCategory;
  result: EventResult;
  /** Coarse city name (see geo.ts). Optional: location is a weak signal on purpose. */
  geoHint?: string;
  geoSource?: GeoSource;
  viaVpn?: boolean;
  /** Slip issuance time (body.iat), ms. Only set when the issuer seal verified. */
  issuedAt?: number;
  /** When the verifier saw it, ms (server clock). */
  timestamp: number;
}

export type RuleId = "loanStacking" | "revokedReplay" | "impossibleTravel" | "networkMasking" | "freshSlipBurst" | "failedSealProbing";

export interface RuleHit {
  rule: RuleId;
  /** Display name, e.g. "Loan stacking". */
  name: string;
  score: number;
  /** Why it fired, in plain words. Never holds claim values or names. */
  detail: string;
}

export type Severity = "none" | "low" | "high" | "critical";

export interface FraudScore {
  score: number;
  hits: RuleHit[];
  /** score >= ALERT_THRESHOLD */
  alert: boolean;
  severity: Severity;
  /** Revoked replay fired: the verifier must refuse whatever else it thinks. */
  block: boolean;
}

export const ALERT_THRESHOLD = 70;
/** At or above this an alert is "critical" (15-lender stacking alone, or a revoked replay). */
export const CRITICAL_THRESHOLD = 80;

export const RULES = {
  loanStacking:      { windowMin: 60, warnAt: 5, criticalAt: 15, warn: 40, critical: 80 },
  revokedReplay:     { score: 100 },
  impossibleTravel:  { km: 300, windowMin: 30, score: { ip: 10, device_gps: 30, verifier_site: 30 } },
  networkMasking:    { score: 15 },
  freshSlipBurst:    { windowMin: 10, verifiers: 3, score: 20 },
  /** "Repeated failed verifications": this many failures (current one included) within the window. */
  failedSealProbing: { windowMin: 60, failures: 3, score: 30 },
} as const;

export const RULE_NAMES: Record<RuleId, string> = {
  loanStacking: "Loan stacking",
  revokedReplay: "Revoked replay",
  impossibleTravel: "Impossible travel",
  networkMasking: "Network masking",
  freshSlipBurst: "Fresh-slip burst",
  failedSealProbing: "Failed-seal probing",
};

/** How far back the store must load history for scoreEvent to see everything it needs. */
export const HISTORY_WINDOW_MS = Math.max(RULES.loanStacking.windowMin, RULES.impossibleTravel.windowMin, RULES.freshSlipBurst.windowMin, RULES.failedSealProbing.windowMin) * 60_000;

/** Results that count as a failed verification for probing: a forged, tampered or stolen slip. */
const PROBE_RESULTS: ReadonlySet<EventResult> = new Set(["failed_seal", "bad_holder_proof", "bad_disclosure"]);

const MIN = 60_000;
const SOURCE_RANK: Record<GeoSource, number> = { verifier_site: 0, device_gps: 1, ip: 2 };
/** The weaker of two sources (a pair is only as trustworthy as its weaker half). */
const weaker = (a: GeoSource, b: GeoSource): GeoSource => (SOURCE_RANK[a] >= SOURCE_RANK[b] ? a : b);

/**
 * Score a new event against recent events for the same fingerprint. `history` may include
 * the event itself (matched by id) and events for other fingerprints or outside the window:
 * both are ignored. Rows stamped slightly later than the event are kept on purpose: concurrent
 * events are stamped before insert and may land in any order, so the one that reads last must
 * see all of them (windows are measured as |t - h.timestamp|).
 */
export function scoreEvent(event: VerificationEvent, history: VerificationEvent[]): FraudScore {
  const t = event.timestamp;
  const past = history.filter(
    (h) => h !== event && (event.id === undefined || h.id !== event.id) && h.slipFingerprint === event.slipFingerprint,
  );
  const within = (min: number) => past.filter((h) => Math.abs(t - h.timestamp) <= min * MIN);
  const hits: RuleHit[] = [];
  const hit = (rule: RuleId, score: number, detail: string) => hits.push({ rule, name: RULE_NAMES[rule], score, detail });

  // Loan stacking: this slip at many distinct lenders within the hour.
  if (event.verifierCategory === "lending") {
    const r = RULES.loanStacking;
    const lenders = new Set([event.verifierId, ...within(r.windowMin).filter((h) => h.verifierCategory === "lending").map((h) => h.verifierId)]);
    if (lenders.size >= r.criticalAt) hit("loanStacking", r.critical, `same slip at ${lenders.size} distinct lending verifiers in ${r.windowMin} min (critical at ${r.criticalAt})`);
    else if (lenders.size >= r.warnAt) hit("loanStacking", r.warn, `same slip at ${lenders.size} distinct lending verifiers in ${r.windowMin} min`);
  }

  // Revoked replay: the status bit is set and the slip was presented anyway.
  if (event.result === "revoked") hit("revokedReplay", RULES.revokedReplay.score, "presented a slip the issuer has revoked");

  // Impossible travel (supporting only): two known cities too far apart too quickly.
  if (event.geoHint) {
    const r = RULES.impossibleTravel;
    let best: { score: number; detail: string } | null = null;
    for (const h of within(r.windowMin)) {
      if (!h.geoHint || h.geoHint === event.geoHint) continue;
      const km = distanceKm(event.geoHint, h.geoHint);
      if (km === null || km <= r.km) continue;
      const src = weaker(event.geoSource ?? "ip", h.geoSource ?? "ip");
      const score = r.score[src];
      if (!best || score > best.score) {
        const mins = Math.round(Math.abs(t - h.timestamp) / MIN);
        best = { score, detail: `${h.geoHint} → ${event.geoHint} (${Math.round(km)} km) in ${mins} min; weakest location source: ${src}` };
      }
    }
    if (best) hit("impossibleTravel", best.score, best.detail);
  }

  // Network masking: the verifier saw a VPN, proxy or data-centre address.
  if (event.viaVpn) hit("networkMasking", RULES.networkMasking.score, "presented through a VPN, proxy or data-centre address");

  // Fresh-slip burst: many verifiers within minutes of issuance.
  if (event.issuedAt !== undefined) {
    const r = RULES.freshSlipBurst;
    const end = event.issuedAt + r.windowMin * MIN;
    if (t >= event.issuedAt && t <= end) {
      const verifiers = new Set([event.verifierId, ...past.filter((h) => h.timestamp >= event.issuedAt! && h.timestamp <= end).map((h) => h.verifierId)]);
      if (verifiers.size >= r.verifiers) hit("freshSlipBurst", r.score, `${verifiers.size} verifiers within ${r.windowMin} min of issuance`);
    }
  }

  // Failed-seal probing: repeated failed verifications of one fingerprint.
  if (PROBE_RESULTS.has(event.result)) {
    const r = RULES.failedSealProbing;
    const failures = 1 + within(r.windowMin).filter((h) => PROBE_RESULTS.has(h.result)).length;
    if (failures >= r.failures) hit("failedSealProbing", r.score, `${failures} failed verifications (seal, holder proof or disclosures) in ${r.windowMin} min`);
  }

  const score = hits.reduce((s, h) => s + h.score, 0);
  const block = hits.some((h) => h.rule === "revokedReplay");
  return { score, hits, alert: score >= ALERT_THRESHOLD, severity: severityOf(score, block), block };
}

export function severityOf(score: number, block = false): Severity {
  if (block || score >= CRITICAL_THRESHOLD) return "critical";
  if (score >= ALERT_THRESHOLD) return "high";
  return score > 0 ? "low" : "none";
}
