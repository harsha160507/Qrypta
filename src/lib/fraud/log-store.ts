import "server-only";
// Supabase-backed FraudStore (tables verification_events and fraud_alerts, migrations 001 +
// 003). Service-role client: these tables have RLS on and no policies.
import type { SupabaseClient } from "@supabase/supabase-js";
import { supabaseAdmin } from "@/lib/db/supabase-admin";
import type { AlertRecord, FraudStore } from "./log";
import { deleteFraudRowsOlderThan } from "./retention";
import { EVENT_RESULTS, GEO_SOURCES, VERIFIER_CATEGORIES, type EventResult, type GeoSource, type RuleHit, type Severity, type VerificationEvent, type VerifierCategory } from "./rules";

const EVENT_COLS = "id, slip_fingerprint, verifier_id, verifier_category, result, geo_hint, geo_source, via_vpn, issued_at, created_at";

interface EventRow {
  id: number;
  slip_fingerprint: string;
  verifier_id: string;
  verifier_category: string;
  result: string;
  geo_hint: string | null;
  geo_source: string | null;
  via_vpn: boolean | null;
  issued_at: string | null;
  created_at: string;
}

const pick = <T extends string>(list: readonly T[], v: string | null, fallback: T): T => (list.includes(v as T) ? (v as T) : fallback);

function toEvent(r: EventRow): VerificationEvent {
  const e: VerificationEvent = {
    id: Number(r.id),
    slipFingerprint: r.slip_fingerprint,
    verifierId: r.verifier_id,
    verifierCategory: pick<VerifierCategory>(VERIFIER_CATEGORIES, r.verifier_category, "other"),
    result: pick<EventResult>(EVENT_RESULTS, r.result, "error"),
    timestamp: Date.parse(r.created_at),
  };
  if (r.geo_hint) e.geoHint = r.geo_hint;
  if (r.geo_source) e.geoSource = pick<GeoSource>(GEO_SOURCES, r.geo_source, "ip");
  if (r.via_vpn) e.viaVpn = true;
  if (r.issued_at) e.issuedAt = Date.parse(r.issued_at);
  return e;
}

const iso = (ms: number) => new Date(ms).toISOString();

export function supabaseFraudStore(client?: SupabaseClient): FraudStore {
  const db = () => (client ??= supabaseAdmin());
  return {
    async insertEvent(e) {
      const { data, error } = await db()
        .from("verification_events")
        .insert({
          slip_fingerprint: e.slipFingerprint,
          verifier_id: e.verifierId,
          verifier_category: e.verifierCategory,
          result: e.result,
          geo_hint: e.geoHint ?? null,
          geo_source: e.geoSource ?? null,
          via_vpn: e.viaVpn ?? false,
          issued_at: e.issuedAt !== undefined ? iso(e.issuedAt) : null,
          created_at: iso(e.timestamp),
        })
        .select("id")
        .single();
      if (error || !data) throw new Error(`fraud event insert failed: ${error?.message ?? "no row"}`);
      return Number(data.id);
    },
    async recentEvents(fp, since) {
      const { data, error } = await db()
        .from("verification_events")
        .select(EVENT_COLS)
        .eq("slip_fingerprint", fp)
        .gte("created_at", iso(since))
        // Newest first: if a fingerprint has more rows than the cap, the oldest are dropped.
        .order("created_at", { ascending: false })
        .limit(1000);
      if (error) throw new Error(`fraud history read failed: ${error.message}`);
      return (data as EventRow[]).map(toEvent);
    },
    async insertAlert(a) {
      const { error } = await db()
        .from("fraud_alerts")
        .insert({ event_id: a.eventId, slip_fingerprint: a.slipFingerprint, score: a.score, severity: a.severity, rules: a.hits, created_at: iso(a.createdAt) });
      if (error) throw new Error(`fraud alert insert failed: ${error.message}`);
    },
    async listAlerts(limit) {
      const { data, error } = await db()
        .from("fraud_alerts")
        .select(`id, slip_fingerprint, score, severity, rules, created_at, verification_events (${EVENT_COLS})`)
        .order("created_at", { ascending: false })
        .limit(limit);
      if (error) throw new Error(`fraud alerts read failed: ${error.message}`);
      return (data as unknown as {
        id: number;
        slip_fingerprint: string;
        score: number;
        severity: string;
        rules: RuleHit[];
        created_at: string;
        verification_events: EventRow | EventRow[] | null;
      }[]).map((r): AlertRecord => {
        const row = Array.isArray(r.verification_events) ? r.verification_events[0] : r.verification_events;
        const { slipFingerprint: _fp, ...event } = row
          ? toEvent(row)
          : { slipFingerprint: "", verifierId: "?", verifierCategory: "other" as const, result: "error" as const, timestamp: Date.parse(r.created_at) };
        return {
          id: Number(r.id),
          slipFingerprint: r.slip_fingerprint,
          score: r.score,
          severity: pick<Severity>(["none", "low", "high", "critical"], r.severity, "high"),
          hits: Array.isArray(r.rules) ? r.rules : [],
          createdAt: Date.parse(r.created_at),
          event,
        };
      });
    },
    async listEvents(limit) {
      const { data, error } = await db().from("verification_events").select(EVENT_COLS).order("created_at", { ascending: false }).limit(limit);
      if (error) throw new Error(`fraud log read failed: ${error.message}`);
      return (data as EventRow[]).map(toEvent);
    },
    async deleteOlderThan(cutoff) {
      return deleteFraudRowsOlderThan(db(), cutoff);
    },
  };
}
