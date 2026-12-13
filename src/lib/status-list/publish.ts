// Publishing the status list and checking it (§7.6). Pure, with the list source injected:
// the GET /api/status-list/[listId] route and the verifier's `isRevoked` hook share one
// publisher, so the verifier reads exactly the payload the route serves (the whole list,
// so nothing is learned about which slip is being checked).
import { compress, decompress, isRevoked as bitIsRevoked } from "./bitstring";
import type { StatusRef } from "@/lib/types/slip";

/** List ids are short tokens; status.list in a slip body is the id (e.g. "1"), resolved on this issuer. */
export const LIST_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

/** Short, so a revoke reaches verifiers and CDNs within seconds in the demo. */
export const STATUS_LIST_MAX_AGE_SECONDS = 5;
/** Verifier side: a status check that takes longer than this fails closed. */
export const STATUS_CHECK_TIMEOUT_MS = 5_000;

/**
 * Postgres `set_bit(bytea, n, v)` numbers bits LSB-first within each byte, while the list
 * is MSB-first (W3C). Status index i therefore lives at Postgres bit position
 * (i >> 3) * 8 + (7 - (i & 7)). supabase/migrations/002_revocation.sql uses this formula.
 */
export function pgBitPosition(index: number): number {
  if (!Number.isSafeInteger(index) || index < 0) throw new RangeError("status index must be a non-negative integer");
  return (index >> 3) * 8 + (7 - (index & 7));
}

/** Where raw list bytes come from (Supabase in the app, memory in tests). null = no such list. */
export interface StatusListSource {
  readBits(listId: string): Promise<Uint8Array | null>;
}

export interface PublishedList {
  id: string;
  /** gzip + base64url of the MSB-first bitstring. */
  encodedList: string;
  /** Number of status entries. */
  size: number;
}

export interface StatusListPublisher {
  get(listId: string): Promise<PublishedList | null>;
  /** Drop the cached copy (called right after a revoke in this process). */
  invalidate(listId: string): void;
}

/**
 * Compress on demand, cached for `ttlMs` per list (default 2 s) so polling verifiers do
 * not hit the database on every request. Concurrent misses share one read.
 */
export function createStatusListPublisher(source: StatusListSource, opts: { ttlMs?: number; now?: () => number } = {}): StatusListPublisher {
  const ttl = opts.ttlMs ?? 2_000;
  const now = opts.now ?? Date.now;
  const cache = new Map<string, { at: number; value: Promise<PublishedList | null> }>();
  return {
    get(listId) {
      if (!LIST_ID_RE.test(listId)) return Promise.resolve(null);
      const hit = cache.get(listId);
      if (hit && now() - hit.at < ttl) return hit.value;
      const value = (async () => {
        const bits = await source.readBits(listId);
        if (!bits) return null;
        return { id: listId, encodedList: await compress(bits), size: bits.length * 8 };
      })();
      const entry = { at: now(), value };
      cache.set(listId, entry);
      // Never cache a failure, but only drop this entry: a newer one may have replaced it.
      value.catch(() => {
        if (cache.get(listId) === entry) cache.delete(listId);
      });
      return value;
    },
    invalidate(listId) {
      cache.delete(listId);
    },
  };
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`status check timed out after ${ms} ms`)), ms);
    p.then(
      (v) => { clearTimeout(t); resolve(v); },
      (e) => { clearTimeout(t); reject(e); },
    );
  });
}

/**
 * The verifier's `isRevoked` hook: fetch the published list (whole), decompress it, read
 * the bit. Throws (so verify.ts fails closed as `revoked`) when the list is unknown, the
 * index is out of range, the payload is malformed, or the check takes longer than `timeoutMs`.
 */
export function createStatusChecker(
  fetchList: (listId: string) => Promise<Pick<PublishedList, "encodedList"> | null>,
  opts: { timeoutMs?: number } = {},
): (ref: StatusRef) => Promise<boolean> {
  const timeoutMs = opts.timeoutMs ?? STATUS_CHECK_TIMEOUT_MS;
  return (ref) =>
    withTimeout(
      (async () => {
        if (typeof ref?.list !== "string" || !LIST_ID_RE.test(ref.list)) throw new Error("unknown status list");
        const published = await fetchList(ref.list);
        if (!published) throw new Error(`status list ${ref.list} not found`);
        const list = await decompress(published.encodedList);
        return bitIsRevoked(list, ref.index); // RangeError for an index outside the list
      })(),
      timeoutMs,
    );
}
