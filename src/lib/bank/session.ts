import "server-only";
// Mock bank login session (phase 3). The wallet logs in to the worker's bank, and the
// bank's issue route takes the worker id from this session, never from the request body.
//
// Token: "v1.<payload>.<mac>", payload = base64url(JSON {sub, sid, iat, exp}),
// mac = base64url(HMAC-SHA-256(SESSION_SECRET, "v1.<payload>")). Stateless: the server
// keeps no session table; logout only clears the cookie (the token stays valid until exp).
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";

export const SESSION_COOKIE = "qrypta_bank";
/** Short: a session exists only to fetch slips right after login. */
export const SESSION_TTL_SECONDS = 15 * 60;
export const SESSION_SECRET_MIN_BYTES = 32;

export interface BankSession {
  /** Worker id at the bank (mock KYC record id). */
  sub: string;
  /** Random per-login id (rate limiting, logs). */
  sid: string;
  iat: number;
  exp: number;
}

const WORKER_ID = /^[a-z0-9-]{1,32}$/;
const B64U = /^[A-Za-z0-9_-]+$/;

type Env = Record<string, string | undefined>;

/** Decode SESSION_SECRET (base64url, at least 32 bytes). Errors never echo the value. */
export function loadSessionSecret(env: Env): Uint8Array {
  const raw = env.SESSION_SECRET?.trim();
  if (!raw) throw new Error("SESSION_SECRET is not set (see .env.example)");
  if (!B64U.test(raw)) throw new Error("SESSION_SECRET must be base64url");
  const bytes = fromB64u(raw);
  if (bytes.length < SESSION_SECRET_MIN_BYTES) throw new Error(`SESSION_SECRET must be at least ${SESSION_SECRET_MIN_BYTES} bytes`);
  return bytes;
}

function mac(secret: Uint8Array, signed: string): string {
  return toB64u(hmac(sha256, secret, utf8(signed)));
}

/** Constant-time comparison of two strings of possibly different length. */
function safeEqual(a: string, b: string): boolean {
  const x = utf8(a);
  const y = utf8(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

export function createSessionToken(workerId: string, secret: Uint8Array, now: Date = new Date()): { token: string; session: BankSession } {
  if (!WORKER_ID.test(workerId)) throw new Error("invalid worker id");
  const iat = Math.floor(now.getTime() / 1000);
  const session: BankSession = { sub: workerId, sid: toB64u(randomBytes(16)), iat, exp: iat + SESSION_TTL_SECONDS };
  const signed = `v1.${toB64u(utf8(JSON.stringify(session)))}`;
  return { token: `${signed}.${mac(secret, signed)}`, session };
}

/** The session in a token, or null if it is malformed, forged, tampered with or expired. Never throws. */
export function verifySessionToken(token: string | undefined | null, secret: Uint8Array, now: Date = new Date()): BankSession | null {
  try {
    if (typeof token !== "string" || token.length > 512) return null;
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== "v1" || !B64U.test(parts[1]) || !B64U.test(parts[2])) return null;
    const signed = `${parts[0]}.${parts[1]}`;
    if (!safeEqual(parts[2], mac(secret, signed))) return null;
    const s = JSON.parse(new TextDecoder().decode(fromB64u(parts[1]))) as Partial<BankSession>;
    if (typeof s !== "object" || s === null) return null;
    if (typeof s.sub !== "string" || !WORKER_ID.test(s.sub)) return null;
    if (typeof s.sid !== "string" || !B64U.test(s.sid)) return null;
    if (!Number.isInteger(s.iat) || !Number.isInteger(s.exp)) return null;
    const t = Math.floor(now.getTime() / 1000);
    if (s.exp! <= t || s.iat! > t + 60 || s.exp! - s.iat! > SESSION_TTL_SECONDS) return null;
    return { sub: s.sub, sid: s.sid, iat: s.iat!, exp: s.exp! };
  } catch {
    return null;
  }
}
