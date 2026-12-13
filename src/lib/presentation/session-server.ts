import "server-only";
// The live session store and the rate limiters for the presentation routes. Kept on
// globalThis so `next dev` hot reloads do not drop open sessions. In memory, one Node
// process: sessions are lost on restart and not shared between instances (demo limitation).
import { createRateLimiter, type RateLimiter } from "@/lib/http/rate-limit";
import { createSessionStore, type SessionStore } from "./session-store";

interface PresentationGlobals {
  store: SessionStore;
  /** POST /api/sessions: 30 per 10 minutes per client address. */
  createLimiter: RateLimiter;
  /** POST /v/{id}: 30 per 10 minutes per client address. */
  presentLimiter: RateLimiter;
  /** GET /v/{id} and the verifier's poll: 1,200 per 10 minutes per address (polling every 1.5 s). */
  readLimiter: RateLimiter;
}

const KEY = Symbol.for("qrypta.presentation");
const g = globalThis as typeof globalThis & { [KEY]?: PresentationGlobals };

export function presentationGlobals(): PresentationGlobals {
  return (g[KEY] ??= {
    store: createSessionStore(),
    createLimiter: createRateLimiter({ limit: 30, windowMs: 10 * 60_000 }),
    presentLimiter: createRateLimiter({ limit: 30, windowMs: 10 * 60_000 }),
    readLimiter: createRateLimiter({ limit: 1200, windowMs: 10 * 60_000 }),
  });
}
