import "server-only";
// Fraud-log singletons on globalThis (one per process, survives `next dev` reloads): the
// store (Supabase by default), the verifier-side recorder with the fingerprint key, the
// retention sweep clock and the rate limiters for the fraud routes.
//
// FRAUD_FINGERPRINT_KEY is read only here, on the verifier side. Issuer modules never import
// this file: the issuer must not be able to compute fingerprints (§7.5).
import { createRateLimiter, type RateLimiter } from "@/lib/http/rate-limit";
import { parseFingerprintKey } from "./fingerprint";
import { memoryFraudStore, type FraudStore } from "./log";
import { supabaseFraudStore } from "./log-store";
import { createFraudRecorder, type FraudRecorder } from "./recorder";

interface FraudGlobals {
  store: FraudStore;
  record: FraudRecorder;
  sweep: { last: number };
  /** POST /api/fraud/events: 600 per 10 minutes per client address. */
  eventLimiter: RateLimiter;
  /** GET /api/fraud/alerts: 600 per 10 minutes per client address (the dashboard polls every 3 s). */
  readLimiter: RateLimiter;
}

const KEY = Symbol.for("qrypta.fraud");
const g = globalThis as typeof globalThis & { [KEY]?: FraudGlobals };

let cachedKey: { raw: string | undefined; bytes: Uint8Array } | null = null;
/** The members' fingerprint key from the environment (re-read if the variable changes, e.g. in tests). */
export function fingerprintKey(): Uint8Array {
  const raw = process.env.FRAUD_FINGERPRINT_KEY;
  if (!cachedKey || cachedKey.raw !== raw) cachedKey = { raw, bytes: parseFingerprintKey(raw) };
  return cachedKey.bytes;
}

function build(store: FraudStore): FraudGlobals {
  const sweep = { last: 0 };
  return {
    store,
    record: createFraudRecorder({ store, key: fingerprintKey, sweep }),
    sweep,
    eventLimiter: createRateLimiter({ limit: 600, windowMs: 10 * 60_000 }),
    readLimiter: createRateLimiter({ limit: 600, windowMs: 10 * 60_000 }),
  };
}

/**
 * Supabase by default. FRAUD_LOG=memory keeps the log in this process instead (lost on
 * restart): a fallback for rehearsals before migration 003 is applied or without network.
 */
export function fraudGlobals(): FraudGlobals {
  return (g[KEY] ??= build(process.env.FRAUD_LOG === "memory" ? memoryFraudStore() : supabaseFraudStore()));
}

/** Swap the database for another store (route tests use memoryFraudStore()). */
export function configureFraudBackend(store: FraudStore): void {
  g[KEY] = build(store);
}
