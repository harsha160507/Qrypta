import { describe, it, expect } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { backoffMs, MAX_ALLOCATE_ATTEMPTS, supabaseSlipStore } from "@/lib/slips/store";
import { DEFAULT_LIST_BITS } from "@/lib/status-list/bitstring";
import type { SlipRow } from "@/lib/slips/issue";

type Row = Record<string, unknown>;

/**
 * Tiny in-memory stand-in for the supabase-js query builder: just the calls the
 * store makes (upsert/select/update/insert with eq filters). `beforeUpdate` lets a
 * test simulate another issuer winning the race between read and update.
 */
function fakeDb(opts: { beforeUpdate?: (tables: Record<string, Row[]>) => void } = {}) {
  const tables: Record<string, Row[]> = { status_lists: [], slips: [] };
  const calls: string[] = [];
  const client = {
    from(table: string) {
      const filters: [string, unknown][] = [];
      let op: { kind: string; payload?: Row | Row[]; opts?: Record<string, unknown> } = { kind: "select" };
      let single = false;
      const match = (r: Row) => filters.every(([k, v]) => r[k] === v);
      const builder = {
        upsert(payload: Row, o: Record<string, unknown>) { op = { kind: "upsert", payload, opts: o }; return builder; },
        update(payload: Row) { op = { kind: "update", payload }; return builder; },
        insert(payload: Row | Row[]) { op = { kind: "insert", payload }; return builder; },
        select() { return builder; },
        eq(k: string, v: unknown) { filters.push([k, v]); return builder; },
        single() { single = true; return builder; },
        then(resolve: (v: { data: unknown; error: { message: string } | null }) => void) {
          calls.push(`${op.kind} ${table}`);
          const rows = tables[table];
          if (op.kind === "upsert") {
            const p = op.payload as Row;
            if (!rows.some((r) => r.id === p.id)) rows.push({ ...p });
            return resolve({ data: null, error: null });
          }
          if (op.kind === "insert") {
            const batch = (Array.isArray(op.payload) ? op.payload : [op.payload]) as Row[];
            const ids = batch.map((r) => r.id);
            // One statement: any conflict rejects the whole batch, as in Postgres.
            if (new Set(ids).size !== ids.length || rows.some((r) => ids.includes(r.id))) {
              return resolve({ data: null, error: { message: "duplicate key" } });
            }
            rows.push(...batch.map((r) => ({ ...r })));
            return resolve({ data: null, error: null });
          }
          if (op.kind === "update") {
            opts.beforeUpdate?.(tables);
            const hit = rows.filter(match);
            hit.forEach((r) => Object.assign(r, op.payload as Row));
            return resolve({ data: hit.map((r) => ({ next_index: r.next_index })), error: null });
          }
          const hit = rows.filter(match);
          return resolve(single ? (hit.length === 1 ? { data: hit[0], error: null } : { data: null, error: { message: "no rows" } }) : { data: hit, error: null });
        },
      };
      return builder;
    },
  };
  return { client: client as unknown as SupabaseClient, tables, calls };
}

const noSleep = { sleep: async () => {}, listId: "1" };
const row = (id: string, index: number): SlipRow => ({
  id, type: "AgeOver18", holder_ed25519: "e", holder_mldsa65: "m", status_list: "1", status_index: index,
  alg: "Ed25519+ML-DSA-65", issued_at: new Date(0).toISOString(), expires_at: new Date(1000).toISOString(), worker_ref: null, covers_through: null,
});

describe("supabaseSlipStore (mocked Supabase)", () => {
  it("creates the status list once, empty, then reserves contiguous ranges", async () => {
    const { client, tables, calls } = fakeDb();
    const store = supabaseSlipStore(client, noSleep);
    expect(await store.allocateStatusIndexes(4)).toEqual([0, 1, 2, 3].map((index) => ({ list: "1", index })));
    expect(await store.allocateStatusIndexes(1)).toEqual([{ list: "1", index: 4 }]);
    expect(await store.allocateStatusIndexes(2)).toEqual([{ list: "1", index: 5 }, { list: "1", index: 6 }]);
    expect(calls.filter((c) => c === "upsert status_lists")).toHaveLength(1);
    expect(calls.filter((c) => c === "update status_lists")).toHaveLength(3); // one CAS per range
    const list = tables.status_lists[0];
    expect(list.next_index).toBe(7);
    expect(list.bits).toBe("\\x" + "00".repeat(DEFAULT_LIST_BITS / 8));
  });

  it("rejects a non-positive count", async () => {
    const store = supabaseSlipStore(fakeDb().client, noSleep);
    await expect(store.allocateStatusIndexes(0)).rejects.toThrow();
  });

  it("does not reset an existing list", async () => {
    const { client, tables } = fakeDb();
    tables.status_lists.push({ id: "1", bits: "\\xff", next_index: 41 });
    const store = supabaseSlipStore(client, noSleep);
    expect(await store.allocateStatusIndexes(1)).toEqual([{ list: "1", index: 41 }]);
    expect(tables.status_lists[0].bits).toBe("\\xff");
  });

  it("retries with jittered exponential backoff when another issuer wins the race", async () => {
    let races = 3;
    const { client } = fakeDb({
      beforeUpdate: (t) => {
        if (races > 0) { races--; (t.status_lists[0].next_index as number) += 4; } // someone else took a range
      },
    });
    const delays: number[] = [];
    const store = supabaseSlipStore(client, { listId: "1", sleep: async (ms) => { delays.push(ms); }, random: () => 0.5 });
    const got = await store.allocateStatusIndexes(4);
    expect(got.map((r) => r.index)).toEqual([12, 13, 14, 15]); // no overlap with the 3 stolen ranges
    expect(delays).toEqual([backoffMs(0, () => 0.5), backoffMs(1, () => 0.5), backoffMs(2, () => 0.5)]);
    expect(delays).toEqual([15, 20, 30]);
  });

  it("gives up after MAX_ALLOCATE_ATTEMPTS collisions", async () => {
    const { client } = fakeDb({ beforeUpdate: (t) => { (t.status_lists[0].next_index as number)++; } });
    const delays: number[] = [];
    const store = supabaseSlipStore(client, { listId: "1", sleep: async (ms) => { delays.push(ms); } });
    await expect(store.allocateStatusIndexes(1)).rejects.toThrow(/colliding/);
    expect(delays).toHaveLength(MAX_ALLOCATE_ATTEMPTS - 1);
  });

  it("backoff grows exponentially with up to 20 ms of jitter", () => {
    for (let a = 0; a < 8; a++) {
      expect(backoffMs(a, () => 0)).toBe(5 * 2 ** a);
      expect(backoffMs(a, () => 0.999)).toBeLessThan(5 * 2 ** a + 20);
    }
  });

  it("refuses a range that would overflow the list", async () => {
    const { client, tables } = fakeDb();
    tables.status_lists.push({ id: "1", bits: "\\x00", next_index: DEFAULT_LIST_BITS - 2 });
    const store = supabaseSlipStore(client, noSleep);
    await expect(store.allocateStatusIndexes(3)).rejects.toThrow(/full/);
    expect(tables.status_lists[0].next_index).toBe(DEFAULT_LIST_BITS - 2);
    expect(await store.allocateStatusIndexes(2)).toHaveLength(2);
  });

  it("inserts all rows in one statement, all or nothing", async () => {
    const { client, tables, calls } = fakeDb();
    const store = supabaseSlipStore(client, noSleep);
    await store.insertSlips([row("a", 0), row("b", 1)]);
    expect(tables.slips.map((r) => r.id)).toEqual(["a", "b"]);
    expect(calls.filter((c) => c === "insert slips")).toHaveLength(1);
    await expect(store.insertSlips([row("c", 2), row("a", 3)])).rejects.toThrow(/slip insert failed/);
    expect(tables.slips.map((r) => r.id)).toEqual(["a", "b"]); // "c" not written
  });
});
