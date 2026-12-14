// Verifier sessions, in memory (demo limitation: one Node process, lost on restart, not
// shared between instances; there is no sessions table). Pure logic with an injectable
// clock; session-server.ts keeps the one live store on globalThis so it survives dev reloads.
//
// Life of a session:  pending --claim()--> verifying --complete()--> done
// - A session is single use: claim() succeeds once, so a replayed presentation gets "used".
// - Pending sessions expire after ttlMs (5 min); claim() on an expired one fails.
// - The outcome (which may hold the disclosed facts) is kept only resultTtlMs after it is
//   reached, then the whole record is dropped. Expired records are kept as tombstones for
//   the same time, so the verifier's poll can say "expired" rather than "not found".
import { toB64u } from "@/lib/crypto/encoding";
import type { FraudSummary } from "@/lib/fraud/log";
import type { RequestedSlip, VerifyResult } from "@/lib/types/slip";
import type { CheckRow, DisclosedClaims } from "./verify";
import type { DemoVerifier } from "./verifiers";

export type SessionState = "pending" | "verifying" | "done";

export interface SessionOutcome {
  /** "error" = verification itself failed unexpectedly (the session is still used up). */
  result: VerifyResult | "error";
  detail: string;
  checks: CheckRow[];
  /** Only for a valid presentation: exactly the requested facts. */
  claims: DisclosedClaims;
  /** Fraud-log score for this verification (absent when no fraud log is wired in). */
  fraud?: FraudSummary;
  /** Size of the presentation as received (UTF-8 bytes of the POST body), for the "why not in the QR" point. */
  presentationBytes?: number;
}

export interface VerifierSession {
  id: string;
  /** Secret handed only to the verifier that created the session; needed to read the result. */
  pollToken: string;
  nonce: string;
  verifier: DemoVerifier;
  required: RequestedSlip[];
  createdAt: number;
  expiresAt: number;
  state: SessionState;
  outcome?: SessionOutcome;
  doneAt?: number;
}

export type Lookup = { ok: true; session: VerifierSession } | { ok: false; reason: "not_found" | "expired" };
export type Claim = { ok: true; session: VerifierSession } | { ok: false; reason: "not_found" | "expired" | "used" };

export interface SessionStore {
  /** New pending session, or null if the store is full of live sessions. */
  create(verifier: DemoVerifier, required: RequestedSlip[]): VerifierSession | null;
  get(id: string): Lookup;
  /** Atomically take a pending, unexpired session for verification (synchronous: no await in between). */
  claim(id: string): Claim;
  complete(id: string, outcome: SessionOutcome): void;
  size(): number;
}

export const SESSION_TTL_MS = 5 * 60_000;
export const RESULT_TTL_MS = 5 * 60_000;
export const MAX_SESSIONS = 500;

const rand = (n: number) => toB64u(globalThis.crypto.getRandomValues(new Uint8Array(n)));

export function createSessionStore(opts: { ttlMs?: number; resultTtlMs?: number; maxSessions?: number; now?: () => number } = {}): SessionStore {
  const ttlMs = opts.ttlMs ?? SESSION_TTL_MS;
  const resultTtlMs = opts.resultTtlMs ?? RESULT_TTL_MS;
  const max = opts.maxSessions ?? MAX_SESSIONS;
  const now = opts.now ?? Date.now;
  const sessions = new Map<string, VerifierSession>();

  const dropAt = (s: VerifierSession) => (s.state === "done" ? s.doneAt! : s.expiresAt) + resultTtlMs;
  const sweep = () => {
    const t = now();
    for (const [id, s] of sessions) if (t >= dropAt(s)) sessions.delete(id);
  };

  return {
    create(verifier, required) {
      sweep();
      if (sessions.size >= max) {
        // Full: drop finished and expired records (oldest first) so only live sessions count.
        const t0 = now();
        for (const [id, s] of sessions) {
          if (sessions.size < max) break;
          if (s.state === "done" || (s.state === "pending" && t0 >= s.expiresAt)) sessions.delete(id);
        }
        if (sessions.size >= max) return null;
      }
      const t = now();
      let id = rand(16);
      while (sessions.has(id)) id = rand(16);
      const s: VerifierSession = {
        id,
        pollToken: rand(32),
        nonce: rand(32),
        verifier,
        required: required.map((r) => (r.optional?.length ? { type: r.type, claims: [...r.claims], optional: [...r.optional] } : { type: r.type, claims: [...r.claims] })),
        createdAt: t,
        expiresAt: t + ttlMs,
        state: "pending",
      };
      sessions.set(id, s);
      return s;
    },
    get(id) {
      sweep();
      const s = sessions.get(id);
      if (!s) return { ok: false, reason: "not_found" };
      if (s.state === "pending" && now() >= s.expiresAt) return { ok: false, reason: "expired" };
      return { ok: true, session: s };
    },
    claim(id) {
      sweep();
      const s = sessions.get(id);
      if (!s) return { ok: false, reason: "not_found" };
      if (s.state !== "pending") return { ok: false, reason: "used" };
      if (now() >= s.expiresAt) return { ok: false, reason: "expired" };
      s.state = "verifying";
      return { ok: true, session: s };
    },
    complete(id, outcome) {
      const s = sessions.get(id);
      if (!s || s.state !== "verifying") return;
      s.state = "done";
      s.outcome = outcome;
      s.doneAt = now();
    },
    size: () => sessions.size,
  };
}

/** Constant-time string comparison (poll tokens). */
export function safeEqual(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
