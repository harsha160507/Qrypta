import "server-only";
// Issuer-side singletons shared by the route handlers: the Supabase stores, the status list
// publisher (and its short cache), the verifier's status checker, and per-worker rate
// limiters. Kept on globalThis so every route bundle (and `next dev` reloads) shares one
// publisher: a revoke in /api/revoke drops the cached list that /api/status-list and
// /v/{id} read, so the next check sees the new bit at once.
import { createRateLimiter, type RateLimiter } from "@/lib/http/rate-limit";
import { createStatusChecker, createStatusListPublisher, type StatusListPublisher, type StatusListSource } from "@/lib/status-list/publish";
import type { StatusRef } from "@/lib/types/slip";
import type { SlipStore } from "./issue";
import type { SlipRegistry } from "./registry";
import { supabaseSlipRegistry, supabaseSlipStore, supabaseStatusListSource } from "./store";

interface IssuerGlobals {
  store: SlipStore;
  registry: SlipRegistry;
  publisher: StatusListPublisher;
  /** Verifier hook for verifyPresentation: whole list, decompressed, 5 s timeout, fails closed. */
  isRevoked: (ref: StatusRef) => Promise<boolean>;
  /** POST /api/revoke: 30 per 10 minutes per worker. */
  revokeLimiter: RateLimiter;
  /** POST /api/income/refresh: 10 per 10 minutes per worker. */
  refreshLimiter: RateLimiter;
  /** GET /api/slips: 300 per 10 minutes per worker. */
  listLimiter: RateLimiter;
  /** GET /api/status-list/{id}: 1,200 per 10 minutes per client address. */
  statusLimiter: RateLimiter;
}

const KEY = Symbol.for("qrypta.issuer");
const g = globalThis as typeof globalThis & { [KEY]?: IssuerGlobals };

export interface IssuerBackend {
  store: SlipStore;
  registry: SlipRegistry;
  statusSource: StatusListSource;
}

function build(backend: IssuerBackend): IssuerGlobals {
  const publisher = createStatusListPublisher(backend.statusSource);
  return {
    store: backend.store,
    registry: backend.registry,
    publisher,
    // This app is the only issuer, so status.list ("1") resolves to its own published
    // list: the same payload GET /api/status-list/1 serves, read in process.
    isRevoked: createStatusChecker((id) => publisher.get(id)),
    revokeLimiter: createRateLimiter({ limit: 30, windowMs: 10 * 60_000 }),
    refreshLimiter: createRateLimiter({ limit: 10, windowMs: 10 * 60_000 }),
    listLimiter: createRateLimiter({ limit: 300, windowMs: 10 * 60_000 }),
    statusLimiter: createRateLimiter({ limit: 1200, windowMs: 10 * 60_000 }),
  };
}

export function issuerGlobals(): IssuerGlobals {
  return (g[KEY] ??= build({ store: supabaseSlipStore(), registry: supabaseSlipRegistry(), statusSource: supabaseStatusListSource() }));
}

/** Swap the database for another backend (route tests use memoryIssuerStore()). */
export function configureIssuerBackend(backend: IssuerBackend): void {
  g[KEY] = build(backend);
}
