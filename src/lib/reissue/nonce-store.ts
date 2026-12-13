import "server-only";
// Supabase-backed NonceStore over the reissue_nonces table (migration 001; RLS on, no
// policies: only the service role reaches it).
import type { SupabaseClient } from "@supabase/supabase-js";
import { supabaseAdmin } from "@/lib/db/supabase-admin";
import type { NonceStore } from "./nonces";

export function supabaseNonceStore(client?: SupabaseClient): NonceStore {
  const db = () => (client ??= supabaseAdmin());
  return {
    async create(nonce, expiresAt) {
      const { error } = await db().from("reissue_nonces").insert({ nonce, expires_at: expiresAt.toISOString(), used: false });
      if (error) throw new Error(`nonce insert failed: ${error.message}`);
    },
    async consume(nonce, now) {
      // One UPDATE ... WHERE used = false AND expires_at > now RETURNING: atomic, so a nonce
      // is consumed by exactly one request even when two race.
      const { data, error } = await db()
        .from("reissue_nonces")
        .update({ used: true })
        .eq("nonce", nonce)
        .eq("used", false)
        .gt("expires_at", now.toISOString())
        .select("nonce");
      if (error) throw new Error(`nonce check failed: ${error.message}`);
      return Array.isArray(data) && data.length === 1;
    },
    async purgeExpired(before) {
      const { data, error } = await db().from("reissue_nonces").delete().lt("expires_at", before.toISOString()).select("nonce");
      if (error) throw new Error(`nonce purge failed: ${error.message}`);
      return data?.length ?? 0;
    },
  };
}
