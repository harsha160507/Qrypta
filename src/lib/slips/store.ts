import "server-only";
// Supabase-backed SlipStore (status index allocation, `slips` index rows), SlipRegistry
// (lookup, revoke via SQL functions) and StatusListSource (raw list bytes).
import type { SupabaseClient } from "@supabase/supabase-js";
import { supabaseAdmin } from "@/lib/db/supabase-admin";
import { DEFAULT_LIST_BITS } from "@/lib/status-list/bitstring";
import type { StatusListSource } from "@/lib/status-list/publish";
import type { ClaimType, StatusRef } from "@/lib/types/slip";
import type { SlipRow, SlipStore } from "./issue";
import type { RevokeOutcome, SlipRecord, SlipRegistry } from "./registry";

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

/** Postgres bytea as PostgREST returns it: "\x" + hex. Throws on anything else. */
export function parseByteaHex(v: unknown): Uint8Array {
  if (typeof v !== "string" || !/^\\x(?:[0-9a-fA-F]{2})*$/.test(v)) throw new Error("status list bits are not a bytea hex string");
  const hex = v.slice(2);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const SLIP_COLUMNS = "id, type, worker_ref, holder_ed25519, holder_mldsa65, status_list, status_index, superseded_by, revoked_at, issued_at, expires_at, covers_through";

function toRecord(r: Record<string, unknown>): SlipRecord {
  return {
    id: r.id as string,
    type: r.type as ClaimType,
    workerRef: (r.worker_ref as string | null) ?? null,
    holder: { ed25519: r.holder_ed25519 as string, mldsa65: (r.holder_mldsa65 as string | null) ?? null },
    status: { list: r.status_list as string, index: r.status_index as number },
    supersededBy: (r.superseded_by as string | null) ?? null,
    revokedAt: (r.revoked_at as string | null) ?? null,
    issuedAt: r.issued_at as string,
    expiresAt: r.expires_at as string,
    coversThrough: (r.covers_through as string | null) ?? null,
  };
}

/**
 * Supabase-backed SlipRegistry. Revocation runs in SQL (revoke_slip / revoke_status_index,
 * migration 002) so the bit flip is atomic and never a read-modify-write from Node.
 */
export function supabaseSlipRegistry(client?: SupabaseClient): SlipRegistry {
  const db = () => (client ??= supabaseAdmin());
  return {
    async getSlip(id) {
      const { data, error } = await db().from("slips").select(SLIP_COLUMNS).eq("id", id).maybeSingle();
      if (error) throw new Error(`slip lookup failed: ${error.message}`);
      return data ? toRecord(data) : null;
    },
    async listSlips(workerRef, limit = 100) {
      const { data, error } = await db()
        .from("slips")
        .select(SLIP_COLUMNS)
        .eq("worker_ref", workerRef)
        .order("issued_at", { ascending: false })
        .limit(Math.min(Math.max(1, limit), 200));
      if (error) throw new Error(`slip list failed: ${error.message}`);
      return (data ?? []).map(toRecord);
    },
    async revokeSlip(id, supersededBy) {
      const { data, error } = await db().rpc("revoke_slip", { p_slip_id: id, p_superseded_by: supersededBy ?? null });
      if (error) throw new Error(`revoke failed: ${error.message}`);
      if (data !== "revoked" && data !== "not_found" && data !== "already_superseded" && data !== "already_revoked") {
        throw new Error("revoke returned an unexpected value");
      }
      return data as RevokeOutcome;
    },
    async liveIncomeSlips(workerRef) {
      const { data, error } = await db()
        .from("slips")
        .select(SLIP_COLUMNS)
        .eq("worker_ref", workerRef)
        .eq("type", "IncomeRecordFY")
        .is("revoked_at", null)
        .is("superseded_by", null);
      if (error) throw new Error(`income slip lookup failed: ${error.message}`);
      return (data ?? []).map(toRecord);
    },
    async supersedeIncome(workerRef, newId) {
      const { data, error } = await db().rpc("supersede_income", { p_worker: workerRef, p_new_id: newId });
      if (error) throw new Error(`supersede failed: ${error.message}`);
      if (!Array.isArray(data) || !data.every((x) => typeof x === "string")) throw new Error("supersede returned an unexpected value");
      return data as string[];
    },
  };
}

/** The raw status list bytes, as stored (MSB-first bitstring). */
export function supabaseStatusListSource(client?: SupabaseClient): StatusListSource {
  const db = () => (client ??= supabaseAdmin());
  return {
    async readBits(listId) {
      const { data, error } = await db().from("status_lists").select("bits").eq("id", listId).maybeSingle();
      if (error) throw new Error(`status list read failed: ${error.message}`);
      return data ? parseByteaHex(data.bits) : null;
    },
  };
}
