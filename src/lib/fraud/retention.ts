// 30-day retention for the fraud log (§7.5). Not server-only, so the cleanup script can use
// it with its own service-role client; the app calls it through log-store.ts.
import type { SupabaseClient } from "@supabase/supabase-js";

const iso = (ms: number) => new Date(ms).toISOString();

/** 30-day retention: delete old alerts, then old events (their remaining alerts cascade). */
export async function deleteFraudRowsOlderThan(client: SupabaseClient, cutoff: number): Promise<{ events: number; alerts: number }> {
  const a = await client.from("fraud_alerts").delete({ count: "exact" }).lt("created_at", iso(cutoff));
  if (a.error) throw new Error(`fraud alert cleanup failed: ${a.error.message}`);
  const e = await client.from("verification_events").delete({ count: "exact" }).lt("created_at", iso(cutoff));
  if (e.error) throw new Error(`fraud event cleanup failed: ${e.error.message}`);
  return { events: e.count ?? 0, alerts: a.count ?? 0 };
}
