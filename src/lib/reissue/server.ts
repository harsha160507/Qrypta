import "server-only";
// Upgrade route singletons: the nonce store (Supabase reissue_nonces), the challenger, the
// classical cutoff (read once from env) and per-address rate limiters. On globalThis like
// slips/server.ts, so `next dev` reloads keep them.
import { createRateLimiter, type RateLimiter } from "@/lib/http/rate-limit";
import { createChallenger, type NonceStore } from "./nonces";
import { supabaseNonceStore } from "./nonce-store";
import { classicalCutoff } from "./policy";

interface ReissueGlobals {
  nonces: NonceStore;
  challenge: ReturnType<typeof createChallenger>;
  classicalCutoff: Date | null;
  /** GET /api/reissue/challenge: 60 per 10 minutes per client address. */
  challengeLimiter: RateLimiter;
  /** POST /api/reissue: 30 per 10 minutes per client address. */
  reissueLimiter: RateLimiter;
}

const KEY = Symbol.for("qrypta.reissue");
const g = globalThis as typeof globalThis & { [KEY]?: ReissueGlobals };

function build(nonces: NonceStore): ReissueGlobals {
  const cutoff = classicalCutoff(process.env);
  if (!cutoff) console.warn("reissue: REISSUE_CLASSICAL_CUTOFF is unset or not a date; classical-only upgrades are refused");
  return {
    nonces,
    challenge: createChallenger(nonces),
    classicalCutoff: cutoff,
    challengeLimiter: createRateLimiter({ limit: 60, windowMs: 10 * 60_000 }),
    reissueLimiter: createRateLimiter({ limit: 30, windowMs: 10 * 60_000 }),
  };
}

export function reissueGlobals(): ReissueGlobals {
  return (g[KEY] ??= build(supabaseNonceStore()));
}

/** Swap the nonce store (route tests use memoryNonceStore()); re-reads the cutoff from env. */
export function configureReissueBackend(nonces: NonceStore): void {
  g[KEY] = build(nonces);
}

/** Mock of the bank's SMS / app notice channel: a server log line (worker id only, no names). */
export function mockNotify(workerRef: string | null, message: string): void {
  console.info(`[mock SMS to worker ${workerRef ?? "unknown"}] ${message}`);
}
