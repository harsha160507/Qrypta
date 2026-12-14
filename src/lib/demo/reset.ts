// Demo reset (phase 9): bring the server-side state back to the demo starting point of
// details.md §7.8: no slips, no reissue nonces, an empty fraud log, and status list "1" with
// every bit clear and next_index 0 (same length as before). Dry run by default.
//
// Order matters for the foreign keys of migrations 001-003:
//   fraud_alerts.event_id -> verification_events.id (on delete cascade): alerts first anyway;
//   slips.superseded_by   -> slips.id (no action): links cleared before the rows go.
// The wallet lives in the phone's IndexedDB and is reset there (/wallet?reset=demo).

/** The issuer's single status list (same value as ISSUER_STATUS_LIST in slips/store.ts, which is server-only). */
export const DEMO_STATUS_LIST = "1";

export interface StatusListState {
  id: string;
  /** Length of the bitstring in bytes (kept by the reset). */
  bytes: number;
  nextIndex: number;
  /** Bits currently set (= revoked status indexes). */
  setBits: number;
}

export interface DemoTables {
  fraudAlerts: number;
  verificationEvents: number;
  reissueNonces: number;
  slips: number;
  /** Slips whose superseded_by points at another slip. */
  supersededLinks: number;
  /** null when the list row does not exist yet (fresh database: created on first issue). */
  statusList: StatusListState | null;
}

export interface DemoResetStore {
  read(listId: string): Promise<DemoTables>;
  deleteFraudAlerts(): Promise<number>;
  deleteVerificationEvents(): Promise<number>;
  deleteReissueNonces(): Promise<number>;
  /** Set superseded_by to null everywhere; returns the rows changed. */
  clearSupersededLinks(): Promise<number>;
  deleteSlips(): Promise<number>;
  /** All bits clear (`bytes` long), next_index 0. */
  resetStatusList(listId: string, bytes: number): Promise<void>;
}

export interface DemoResetReport {
  applied: boolean;
  before: DemoTables;
  /** Only when applied: the state read back afterwards. */
  after: DemoTables | null;
  deleted: { fraudAlerts: number; verificationEvents: number; reissueNonces: number; slips: number; supersededLinks: number } | null;
}

/** Count set bits in a bitstring. */
export function countSetBits(bits: Uint8Array): number {
  let n = 0;
  for (const b of bits) {
    let x = b;
    while (x) {
      n += x & 1;
      x >>= 1;
    }
  }
  return n;
}

/** Read the state; with `apply`, wipe it in a foreign-key-safe order and read it again. */
export async function resetDemo(store: DemoResetStore, opts: { apply: boolean; listId?: string }): Promise<DemoResetReport> {
  const listId = opts.listId ?? DEMO_STATUS_LIST;
  const before = await store.read(listId);
  if (!opts.apply) return { applied: false, before, after: null, deleted: null };

  const fraudAlerts = await store.deleteFraudAlerts();
  const verificationEvents = await store.deleteVerificationEvents();
  const reissueNonces = await store.deleteReissueNonces();
  const supersededLinks = await store.clearSupersededLinks();
  const slips = await store.deleteSlips();
  // Bits last: if anything above failed, no revoked slip has had its bit cleared.
  if (before.statusList) await store.resetStatusList(listId, before.statusList.bytes);

  const after = await store.read(listId);
  return { applied: true, before, after, deleted: { fraudAlerts, verificationEvents, reissueNonces, slips, supersededLinks } };
}

/** Human-readable lines for the script. */
export function describeTables(t: DemoTables): string[] {
  const list = t.statusList
    ? `status list ${t.statusList.id}: next_index ${t.statusList.nextIndex}, ${t.statusList.setBits} revoked bit${t.statusList.setBits === 1 ? "" : "s"}, ${t.statusList.bytes * 8} bits long`
    : "status list: not created yet (made on the first issue)";
  return [
    `slips:               ${t.slips} (${t.supersededLinks} with superseded_by)`,
    `reissue_nonces:      ${t.reissueNonces}`,
    `verification_events: ${t.verificationEvents}`,
    `fraud_alerts:        ${t.fraudAlerts}`,
    list,
  ];
}

// ---------- memory store (tests) ----------

export interface MemoryDemoState {
  fraudAlerts: { id: number; eventId: number | null }[];
  verificationEvents: { id: number }[];
  reissueNonces: string[];
  slips: { id: string; supersededBy: string | null }[];
  statusLists: Map<string, { bits: Uint8Array; nextIndex: number }>;
}

/**
 * In-memory store with the database's foreign keys: deleting events cascades to their
 * alerts, and deleting slips while a superseded_by link exists throws (stricter than
 * Postgres, which only checks at the end of the statement, so the order is tested).
 */
export function memoryDemoStore(state: MemoryDemoState): DemoResetStore & { state: MemoryDemoState } {
  return {
    state,
    async read(listId) {
      const l = state.statusLists.get(listId);
      return {
        fraudAlerts: state.fraudAlerts.length,
        verificationEvents: state.verificationEvents.length,
        reissueNonces: state.reissueNonces.length,
        slips: state.slips.length,
        supersededLinks: state.slips.filter((s) => s.supersededBy !== null).length,
        statusList: l ? { id: listId, bytes: l.bits.length, nextIndex: l.nextIndex, setBits: countSetBits(l.bits) } : null,
      };
    },
    async deleteFraudAlerts() {
      const n = state.fraudAlerts.length;
      state.fraudAlerts = [];
      return n;
    },
    async deleteVerificationEvents() {
      const n = state.verificationEvents.length;
      const gone = new Set(state.verificationEvents.map((e) => e.id));
      state.verificationEvents = [];
      state.fraudAlerts = state.fraudAlerts.filter((a) => a.eventId === null || !gone.has(a.eventId));
      return n;
    },
    async deleteReissueNonces() {
      const n = state.reissueNonces.length;
      state.reissueNonces = [];
      return n;
    },
    async clearSupersededLinks() {
      let n = 0;
      for (const s of state.slips) {
        if (s.supersededBy !== null) {
          s.supersededBy = null;
          n++;
        }
      }
      return n;
    },
    async deleteSlips() {
      if (state.slips.some((s) => s.supersededBy !== null)) throw new Error("slips_superseded_by_fkey: a slip still references another slip");
      const n = state.slips.length;
      state.slips = [];
      return n;
    },
    async resetStatusList(listId, bytes) {
      if (!state.statusLists.has(listId)) throw new Error(`status list ${listId} not found`);
      state.statusLists.set(listId, { bits: new Uint8Array(bytes), nextIndex: 0 });
    },
  };
}
