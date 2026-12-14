// Supabase version of DemoResetStore. Not server-only, so `npm run demo:reset` can use it
// with its own service-role client (like fraud/retention.ts). Never imported by the app.
import type { SupabaseClient } from "@supabase/supabase-js";
import { countSetBits, type DemoResetStore } from "./reset";

/** Postgres bytea as PostgREST returns it ("\x" + hex). Same as parseByteaHex in slips/store.ts,
 *  copied because store.ts is server-only and its import throws under tsx. */
function parseHex(v: unknown): Uint8Array {
  if (typeof v !== "string" || !/^\\x(?:[0-9a-fA-F]{2})*$/.test(v)) throw new Error("status list bits are not a bytea hex string");
  const hex = v.slice(2);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function supabaseDemoStore(db: SupabaseClient): DemoResetStore {
  async function count(table: string, notNull: string): Promise<number> {
    const { count: n, error } = await db.from(table).select(notNull, { count: "exact", head: true }).not(notNull, "is", null);
    if (error) throw new Error(`count ${table} failed: ${error.message}`);
    return n ?? 0;
  }
  // PostgREST refuses an unfiltered DELETE; "key is not null" matches every row.
  async function deleteAll(table: string, key: string): Promise<number> {
    const { count: n, error } = await db.from(table).delete({ count: "exact" }).not(key, "is", null);
    if (error) throw new Error(`delete ${table} failed: ${error.message}`);
    return n ?? 0;
  }
  return {
    async read(listId) {
      const [fraudAlerts, verificationEvents, reissueNonces, slips, supersededLinks] = await Promise.all([
        count("fraud_alerts", "id"),
        count("verification_events", "id"),
        count("reissue_nonces", "nonce"),
        count("slips", "id"),
        count("slips", "superseded_by"),
      ]);
      const { data, error } = await db.from("status_lists").select("bits, next_index").eq("id", listId).maybeSingle();
      if (error) throw new Error(`status list read failed: ${error.message}`);
      let statusList = null;
      if (data) {
        const bits = parseHex(data.bits);
        statusList = { id: listId, bytes: bits.length, nextIndex: data.next_index as number, setBits: countSetBits(bits) };
      }
      return { fraudAlerts, verificationEvents, reissueNonces, slips, supersededLinks, statusList };
    },
    deleteFraudAlerts: () => deleteAll("fraud_alerts", "id"),
    deleteVerificationEvents: () => deleteAll("verification_events", "id"),
    deleteReissueNonces: () => deleteAll("reissue_nonces", "nonce"),
    async clearSupersededLinks() {
      const { count: n, error } = await db.from("slips").update({ superseded_by: null }, { count: "exact" }).not("superseded_by", "is", null);
      if (error) throw new Error(`clear superseded_by failed: ${error.message}`);
      return n ?? 0;
    },
    deleteSlips: () => deleteAll("slips", "id"),
    async resetStatusList(listId, bytes) {
      const { data, error } = await db
        .from("status_lists")
        .update({ bits: "\\x" + "00".repeat(bytes), next_index: 0, updated_at: new Date().toISOString() })
        .eq("id", listId)
        .select("id");
      if (error) throw new Error(`status list reset failed: ${error.message}`);
      if (!data || data.length !== 1) throw new Error(`status list ${listId} not found`);
    },
  };
}
