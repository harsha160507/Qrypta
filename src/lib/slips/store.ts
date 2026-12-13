import "server-only";
// Supabase-backed SlipStore: status index allocation and the `slips` index rows.
import type { SupabaseClient } from "@supabase/supabase-js";
import { supabaseAdmin } from "@/lib/db/supabase-admin";
import { DEFAULT_LIST_BITS } from "@/lib/status-list/bitstring";
import type { StatusRef } from "@/lib/types/slip";
import type { SlipRow, SlipStore } from "./issue";

/** The issuer's single status list in the demo. */
export const ISSUER_STATUS_LIST = "1";
export const MAX_ALLOCATE_ATTEMPTS = 10;

/** Jittered exponential backoff before retry `attempt` (0-based): 5·2^attempt + up to 20 ms. */
export function backoffMs(attempt: number, random: () => number = Math.random): number {
  return 5 * 2 ** attempt + random() * 20;
}

/** Postgres bytea hex literal for an all-zero list (nothing revoked). */
function emptyBitsHex(bits: number): string {
  return "\\x" + "00".repeat(bits / 8);
}

export interface StoreOptions {
  listId?: string;
  /** Injected for tests; defaults to a real timer. */
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
}

export function supabaseSlipStore(client?: SupabaseClient, opts: StoreOptions = {}): SlipStore {
  const listId = opts.listId ?? ISSUER_STATUS_LIST;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  // Created on first use, so a missing env var surfaces as an issuance error, not at import.
  const db = () => (client ??= supabaseAdmin());
  let ensured: Promise<void> | null = null;

  async function ensureList(): Promise<void> {
    // Insert the list once; an existing row (and its bits) is left untouched.
    const { error } = await db()
      .from("status_lists")
      .upsert({ id: listId, bits: emptyBitsHex(DEFAULT_LIST_BITS), next_index: 0 }, { onConflict: "id", ignoreDuplicates: true });
    if (error) throw new Error(`status list setup failed: ${error.message}`);
  }

  return {
    async allocateStatusIndexes(count: number): Promise<StatusRef[]> {
      if (!Number.isSafeInteger(count) || count <= 0) throw new Error("count must be a positive integer");
      if (!ensured) ensured = ensureList().catch((e) => { ensured = null; throw e; });
      await ensured;

      // One compare-and-swap reserves the whole range [start, start + count):
      // concurrent issuers cannot get overlapping bits.
      for (let attempt = 0; attempt < MAX_ALLOCATE_ATTEMPTS; attempt++) {
        if (attempt > 0) await sleep(backoffMs(attempt - 1, opts.random));
        const { data: row, error } = await db().from("status_lists").select("next_index").eq("id", listId).single();
        if (error || !row) throw new Error(`status list read failed: ${error?.message ?? "missing row"}`);
        const start = row.next_index as number;
        if (start + count > DEFAULT_LIST_BITS) throw new Error(`status list ${listId} is full`);
        const { data: updated, error: upErr } = await db()
          .from("status_lists")
          .update({ next_index: start + count, updated_at: new Date().toISOString() })
          .eq("id", listId)
          .eq("next_index", start)
          .select("next_index");
        if (upErr) throw new Error(`status index allocation failed: ${upErr.message}`);
        if (updated && updated.length === 1) {
          return Array.from({ length: count }, (_, i) => ({ list: listId, index: start + i }));
        }
      }
      throw new Error("status index allocation kept colliding; try again");
    },

    async insertSlips(rows: SlipRow[]): Promise<void> {
      if (rows.length === 0) return;
      // A single multi-row INSERT is one statement, so Postgres applies it all or nothing.
      const { error } = await db().from("slips").insert(rows);
      if (error) throw new Error(`slip insert failed: ${error.message}`);
    },
  };
}
