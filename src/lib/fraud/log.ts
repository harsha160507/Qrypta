// The shared fraud log (§7.5): pseudonymous verification events, scoring, alerts, retention.
// The store is an interface with an in-memory version here (tests, and the demo fallback)
// and a Supabase version in log-store.ts (server-only). Pure apart from the store.
//
// A row holds only: fingerprint, verifier id + category, result, coarse city + its source,
// VPN flag, slip issuance time, timestamp. No name, Aadhaar digits, claim values or images.
import { HISTORY_WINDOW_MS, scoreEvent, type FraudScore, type RuleHit, type Severity, type VerificationEvent } from "./rules";

/** The log keeps rows this long (the rules look at an hour at most). */
export const RETENTION_MS = 30 * 24 * 60 * 60_000;
/** recordEvent runs the retention sweep at most this often. */
export const SWEEP_EVERY_MS = 60 * 60_000;

export interface AlertRecord {
  id: number;
  slipFingerprint: string;
  score: number;
  severity: Severity;
  hits: RuleHit[];
  createdAt: number;
  /** The log row that raised it. */
  event: Omit<VerificationEvent, "slipFingerprint">;
}

export interface NewAlert {
  eventId: number;
  slipFingerprint: string;
  score: number;
  severity: Severity;
  hits: RuleHit[];
  createdAt: number;
}

export interface FraudStore {
  /** Store an event; returns its row id. */
  insertEvent(e: VerificationEvent): Promise<number>;
  /** Events for one fingerprint with timestamp >= sinceMs (any order). */
  recentEvents(fingerprint: string, sinceMs: number): Promise<VerificationEvent[]>;
  insertAlert(a: NewAlert): Promise<void>;
  /** Newest first. */
  listAlerts(limit: number): Promise<AlertRecord[]>;
  /** Newest first. */
  listEvents(limit: number): Promise<VerificationEvent[]>;
  /** Delete events (and their alerts) older than cutoffMs; returns rows deleted. */
  deleteOlderThan(cutoffMs: number): Promise<{ events: number; alerts: number }>;
}

export interface ScoredEvent extends FraudScore {
  eventId: number;
}

export interface RecordOptions {
  now?: () => number;
  /** Shared sweep clock (fraud/server.ts keeps one per process). */
  sweep?: { last: number };
}

/**
 * Store the event, load that fingerprint's recent history, score it, and write an alert if
 * the score reaches the threshold. Inserting first means two concurrent events for one slip
 * each see the other. Runs the 30-day retention sweep at most once an hour (best effort).
 */
export async function recordEvent(event: VerificationEvent, store: FraudStore, opts: RecordOptions = {}): Promise<ScoredEvent> {
  const now = opts.now ?? Date.now;
  const id = await store.insertEvent(event);
  const stored = { ...event, id };
  const history = await store.recentEvents(event.slipFingerprint, event.timestamp - HISTORY_WINDOW_MS);
  const scored = scoreEvent(stored, history);
  if (scored.alert) {
    await store.insertAlert({ eventId: id, slipFingerprint: event.slipFingerprint, score: scored.score, severity: scored.severity, hits: scored.hits, createdAt: now() });
  }
  if (opts.sweep && now() - opts.sweep.last >= SWEEP_EVERY_MS) {
    opts.sweep.last = now();
    store.deleteOlderThan(now() - RETENTION_MS).catch((e) => console.error("fraud log retention sweep failed:", e instanceof Error ? e.message : e));
  }
  return { ...scored, eventId: id };
}

/** What the verifier screen gets: the strongest result across the slips of one presentation. */
export type FraudSummary =
  | { status: "ok"; score: number; alert: boolean; severity: Severity; hits: RuleHit[] }
  | { status: "unavailable" };

/** Combine per-slip scores: the highest score wins; hits are merged (deduplicated by rule, highest kept). */
export function summarize(scores: FraudScore[]): FraudSummary {
  if (scores.length === 0) return { status: "ok", score: 0, alert: false, severity: "none", hits: [] };
  const top = scores.reduce((a, b) => (b.score > a.score ? b : a));
  const byRule = new Map<string, RuleHit>();
  for (const h of scores.flatMap((s) => s.hits)) {
    const prev = byRule.get(h.rule);
    if (!prev || h.score > prev.score) byRule.set(h.rule, h);
  }
  return { status: "ok", score: top.score, alert: top.alert, severity: top.severity, hits: [...byRule.values()].sort((a, b) => b.score - a.score) };
}

/** In-memory store: tests, and the fallback when Supabase is not configured. */
export function memoryFraudStore(): FraudStore & { events: VerificationEvent[]; alerts: (NewAlert & { id: number })[] } {
  const events: VerificationEvent[] = [];
  const alerts: (NewAlert & { id: number })[] = [];
  let nextEvent = 1;
  let nextAlert = 1;
  const strip = ({ slipFingerprint: _fp, ...rest }: VerificationEvent) => rest;
  return {
    events,
    alerts,
    async insertEvent(e) {
      const id = nextEvent++;
      events.push({ ...e, id });
      return id;
    },
    async recentEvents(fp, since) {
      return events.filter((e) => e.slipFingerprint === fp && e.timestamp >= since).map((e) => ({ ...e }));
    },
    async insertAlert(a) {
      alerts.push({ ...a, id: nextAlert++ });
    },
    async listAlerts(limit) {
      return alerts
        .slice(-limit)
        .reverse()
        .map((a) => {
          const ev = events.find((e) => e.id === a.eventId);
          return { id: a.id, slipFingerprint: a.slipFingerprint, score: a.score, severity: a.severity, hits: a.hits, createdAt: a.createdAt, event: ev ? strip(ev) : { verifierId: "?", verifierCategory: "other", result: "error", timestamp: a.createdAt } };
        });
    },
    async listEvents(limit) {
      return events.slice(-limit).reverse().map((e) => ({ ...e }));
    },
    async deleteOlderThan(cutoff) {
      const old = new Set(events.filter((e) => e.timestamp < cutoff).map((e) => e.id));
      const keptAlerts = alerts.filter((a) => !old.has(a.eventId) && a.createdAt >= cutoff);
      const counts = { events: old.size, alerts: alerts.length - keptAlerts.length };
      events.splice(0, events.length, ...events.filter((e) => !old.has(e.id)));
      alerts.splice(0, alerts.length, ...keptAlerts);
      return counts;
    },
  };
}
