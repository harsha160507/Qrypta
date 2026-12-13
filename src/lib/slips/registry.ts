// The issuer's view of issued slips after issuance: look one up, list a worker's slips,
// revoke (flip its status bit, optionally mark it superseded). Supabase implements it in
// store.ts; memoryIssuerStore() below implements the same contract for tests and mirrors
// the SQL in supabase/migrations/002_revocation.sql, including Postgres' LSB-first set_bit.
import { createList, DEFAULT_LIST_BITS } from "@/lib/status-list/bitstring";
import { pgBitPosition, type StatusListSource } from "@/lib/status-list/publish";
import type { ClaimType, StatusRef } from "@/lib/types/slip";
import type { SlipRow, SlipStore } from "./issue";

/** A `slips` row as the issuer reads it back. Ids, keys, status and dates only. */
export interface SlipRecord {
  id: string;
  type: ClaimType;
  workerRef: string | null;
  holder: { ed25519: string; mldsa65: string | null };
  status: StatusRef;
  supersededBy: string | null;
  revokedAt: string | null;
  issuedAt: string;
  expiresAt: string;
  /** Income slips: last month covered ("YYYY-MM"); null otherwise or on rows before migration 002. */
  coversThrough: string | null;
}

/**
 * Outcome of revokeSlip. With a successor given: "already_superseded" (one is already set)
 * or "already_revoked" (revoked meanwhile, e.g. by /api/revoke); nothing changes then.
 */
export type RevokeOutcome = "revoked" | "not_found" | "already_superseded" | "already_revoked";

export interface SlipRegistry {
  getSlip(id: string): Promise<SlipRecord | null>;
  /** A worker's slips, newest first (at most `limit`). */
  listSlips(workerRef: string, limit?: number): Promise<SlipRecord[]>;
  /**
   * Atomically: set the slip's status bit, stamp revoked_at (first time only) and, if
   * `supersededBy` is given, set superseded_by unless the slip already has a successor or
   * is already revoked (then nothing changes). Idempotent without a successor.
   */
  revokeSlip(id: string, supersededBy?: string): Promise<RevokeOutcome>;
  /** The worker's IncomeRecordFY slips that are neither revoked nor superseded (any number). */
  liveIncomeSlips(workerRef: string): Promise<SlipRecord[]>;
  /**
   * Atomically revoke every live income slip of the worker issued no later than `newId`
   * (other than `newId`), with superseded_by = newId. Returns the status list ids changed.
   */
  supersedeIncome(workerRef: string, newId: string): Promise<string[]>;
}

export const SLIP_ID_RE = /^[A-Za-z0-9_-]{43}$/; // base64url SHA-256

/** Simulates Postgres set_bit(bytea, n, 1): bit n is bit (n % 8) of byte n / 8, LSB first. */
export function pgSetBit(bytes: Uint8Array, n: number): void {
  if (!Number.isSafeInteger(n) || n < 0 || n >= bytes.length * 8) throw new RangeError("index out of valid range");
  bytes[n >> 3] |= 1 << (n & 7);
}

export interface MemoryIssuerStore extends SlipStore, SlipRegistry, StatusListSource {
  rows: Map<string, SlipRow & { superseded_by: string | null; revoked_at: string | null }>;
  lists: Map<string, { bits: Uint8Array; nextIndex: number }>;
}

/** In-memory issuer database (tests and local experiments). Same semantics as the Supabase store + SQL functions. */
export function memoryIssuerStore(opts: { listId?: string; bits?: number; now?: () => Date } = {}): MemoryIssuerStore {
  const listId = opts.listId ?? "1";
  const now = opts.now ?? (() => new Date());
  const rows: MemoryIssuerStore["rows"] = new Map();
  const lists: MemoryIssuerStore["lists"] = new Map([[listId, { bits: createList(opts.bits ?? DEFAULT_LIST_BITS), nextIndex: 0 }]]);

  const toRecord = (r: MemoryIssuerStore["rows"] extends Map<string, infer V> ? V : never): SlipRecord => ({
    id: r.id,
    type: r.type,
    workerRef: r.worker_ref,
    holder: { ed25519: r.holder_ed25519, mldsa65: r.holder_mldsa65 },
    status: { list: r.status_list, index: r.status_index },
    supersededBy: r.superseded_by,
    revokedAt: r.revoked_at,
    issuedAt: r.issued_at,
    expiresAt: r.expires_at,
    coversThrough: r.covers_through,
  });

  const setBit = (r: { status_list: string; status_index: number }) => {
    const l = lists.get(r.status_list);
    if (!l) throw new Error(`status list ${r.status_list} not found`);
    // Same arithmetic as revoke_status_index() in SQL.
    pgSetBit(l.bits, pgBitPosition(r.status_index));
  };
  const isLiveIncome = (r: { type: string; revoked_at: string | null; superseded_by: string | null }) =>
    r.type === "IncomeRecordFY" && r.revoked_at === null && r.superseded_by === null;

  return {
    rows,
    lists,
    async allocateStatusIndexes(count) {
      const l = lists.get(listId)!;
      if (l.nextIndex + count > l.bits.length * 8) throw new Error(`status list ${listId} is full`);
      const start = l.nextIndex;
      l.nextIndex += count;
      return Array.from({ length: count }, (_, i) => ({ list: listId, index: start + i }));
    },
    async insertSlips(newRows) {
      if (newRows.some((r) => rows.has(r.id))) throw new Error("duplicate slip id");
      for (const r of newRows) rows.set(r.id, { ...r, superseded_by: null, revoked_at: null });
    },
    async getSlip(id) {
      const r = rows.get(id);
      return r ? toRecord(r) : null;
    },
    async listSlips(workerRef, limit = 100) {
      return [...rows.values()]
        .filter((r) => r.worker_ref === workerRef)
        .sort((a, b) => b.issued_at.localeCompare(a.issued_at))
        .slice(0, limit)
        .map(toRecord);
    },
    async revokeSlip(id, supersededBy) {
      const r = rows.get(id);
      if (!r) return "not_found";
      if (supersededBy !== undefined && r.superseded_by !== null) return "already_superseded";
      if (supersededBy !== undefined && r.revoked_at !== null) return "already_revoked";
      setBit(r);
      r.revoked_at ??= now().toISOString();
      if (supersededBy !== undefined) r.superseded_by = supersededBy;
      return "revoked";
    },
    async liveIncomeSlips(workerRef) {
      return [...rows.values()].filter((r) => r.worker_ref === workerRef && isLiveIncome(r)).map(toRecord);
    },
    async supersedeIncome(workerRef, newId) {
      const fresh = rows.get(newId);
      if (!fresh || fresh.worker_ref !== workerRef || fresh.type !== "IncomeRecordFY") throw new Error("new income slip not found for worker");
      const changed = new Set<string>();
      for (const r of rows.values()) {
        if (r.id === newId || r.worker_ref !== workerRef || !isLiveIncome(r) || r.issued_at > fresh.issued_at) continue;
        setBit(r);
        r.revoked_at = now().toISOString();
        r.superseded_by = newId;
        changed.add(r.status_list);
      }
      return [...changed];
    },
    async readBits(id) {
      const l = lists.get(id);
      return l ? l.bits.slice() : null;
    },
  };
}
