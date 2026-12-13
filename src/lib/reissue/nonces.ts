// One-time upgrade challenges (§7.7 step 2): GET /api/reissue/challenge -> {nonce, expiresAt}.
// A nonce is valid for NONCE_TTL_MS and can be consumed once; consuming is a single atomic
// step (Supabase: one conditional UPDATE on reissue_nonces), so two requests can never both
// use the same nonce. memoryNonceStore() has the same contract for tests.
import { toB64u } from "@/lib/crypto/encoding";

export const NONCE_TTL_MS = 5 * 60_000;
/** 32 random bytes, base64url. */
export const NONCE_RE = /^[A-Za-z0-9_-]{43}$/;

export interface NonceStore {
  /** Store a fresh nonce, unused, valid until `expiresAt`. */
  create(nonce: string, expiresAt: Date): Promise<void>;
  /** Atomically mark it used. True only if it existed, was unused and had not expired at `now`. */
  consume(nonce: string, now: Date): Promise<boolean>;
  /** Delete nonces that expired before `before`. Returns how many. */
  purgeExpired(before: Date): Promise<number>;
}

export function newNonce(): string {
  return toB64u(crypto.getRandomValues(new Uint8Array(32)));
}

/** Issue a challenge. Expired nonces are purged at most once per `purgeEveryMs` (best effort). */
export function createChallenger(store: NonceStore, opts: { purgeEveryMs?: number } = {}) {
  const every = opts.purgeEveryMs ?? 10 * 60_000;
  let lastPurge = 0;
  return async (now: Date = new Date()): Promise<{ nonce: string; expiresAt: number }> => {
    const nonce = newNonce();
    const expiresAt = new Date(now.getTime() + NONCE_TTL_MS);
    await store.create(nonce, expiresAt);
    if (now.getTime() - lastPurge >= every) {
      lastPurge = now.getTime();
      store.purgeExpired(new Date(now.getTime() - 60 * 60_000)).catch((e) =>
        console.error("reissue: purging old nonces failed:", e instanceof Error ? e.message : e),
      );
    }
    return { nonce, expiresAt: expiresAt.getTime() };
  };
}

export function memoryNonceStore(): NonceStore & { rows: Map<string, { expiresAt: Date; used: boolean }> } {
  const rows = new Map<string, { expiresAt: Date; used: boolean }>();
  return {
    rows,
    async create(nonce, expiresAt) {
      if (rows.has(nonce)) throw new Error("duplicate nonce");
      rows.set(nonce, { expiresAt, used: false });
    },
    async consume(nonce, now) {
      const r = rows.get(nonce);
      if (!r || r.used || r.expiresAt.getTime() <= now.getTime()) return false;
      r.used = true;
      return true;
    },
    async purgeExpired(before) {
      let n = 0;
      for (const [k, r] of rows) if (r.expiresAt.getTime() < before.getTime()) rows.delete(k), n++;
      return n;
    },
  };
}
