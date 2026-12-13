// Verifier side of the fraud log: turn one verification into one event per slip
// (fingerprinted with the members' key), record and score each, and summarise for the
// verifier screen. Pure apart from the injected store and key; fraud/server.ts wires the
// live ones. A failure or timeout here never changes the verdict: it yields "unavailable".
import { slipFingerprint } from "./fingerprint";
import { recordEvent, summarize, type FraudStore, type FraudSummary } from "./log";
import type { EventResult, GeoSource, VerifierCategory } from "./rules";

export interface SlipOutcome {
  /** Recomputed from the received body (never a sent id). */
  slipId: string;
  result: EventResult;
  /** Sealed body iat in ms, only when that slip's issuer seal verified. */
  issuedAt?: number;
}

export interface VerifierContext {
  id: string;
  category: VerifierCategory;
  /** Registered site city (in-person checks), the strongest location source. */
  site?: string;
  /** Optional weaker hints a verifier may have (phone GPS city with consent, IP city). */
  geo?: { city: string; source: GeoSource };
  viaVpn?: boolean;
}

export type FraudRecorder = (slips: SlipOutcome[], verifier: VerifierContext) => Promise<FraudSummary>;

export interface RecorderDeps {
  store: FraudStore;
  /** FRAUD_FINGERPRINT_KEY bytes; a getter so a missing key fails per call, not at import. */
  key: () => Uint8Array;
  now?: () => number;
  sweep?: { last: number };
  /** Give up after this long (default 4 s): the verdict is returned without a fraud score. */
  timeoutMs?: number;
}

export const DEFAULT_FRAUD_TIMEOUT_MS = 4000;

export function createFraudRecorder(deps: RecorderDeps): FraudRecorder {
  const now = deps.now ?? Date.now;
  return async (slips, verifier) => {
    const work = (async () => {
      const key = deps.key();
      const t = now();
      const geo = verifier.site ? { geoHint: verifier.site, geoSource: "verifier_site" as const } : verifier.geo ? { geoHint: verifier.geo.city, geoSource: verifier.geo.source } : {};
      // Sequential: events for different slips of one presentation never interact, and the
      // store sees a steady order.
      const scores = [];
      for (const s of slips) {
        scores.push(
          await recordEvent(
            {
              slipFingerprint: slipFingerprint(s.slipId, key),
              verifierId: verifier.id,
              verifierCategory: verifier.category,
              result: s.result,
              ...geo,
              ...(verifier.viaVpn ? { viaVpn: true } : {}),
              ...(s.issuedAt !== undefined ? { issuedAt: s.issuedAt } : {}),
              timestamp: t,
            },
            deps.store,
            { now, sweep: deps.sweep },
          ),
        );
      }
      return summarize(scores);
    })();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<FraudSummary>((resolve) => {
      timer = setTimeout(() => resolve({ status: "unavailable" }), deps.timeoutMs ?? DEFAULT_FRAUD_TIMEOUT_MS);
    });
    try {
      return await Promise.race([work, timeout]);
    } catch (e) {
      console.error("fraud log unavailable:", e instanceof Error ? e.message : e);
      return { status: "unavailable" };
    } finally {
      clearTimeout(timer);
      work.catch(() => {}); // a late failure after the timeout is not an unhandled rejection
    }
  };
}
