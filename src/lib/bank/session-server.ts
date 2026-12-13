import "server-only";
// Route-handler glue for the mock bank session: secret from env, cookie read/write,
// and the in-memory rate limiters (one Node process in the demo; they reset on restart).
import type { NextRequest, NextResponse } from "next/server";
import { createRateLimiter } from "@/lib/http/rate-limit";
import { loadSessionSecret, SESSION_COOKIE, SESSION_TTL_SECONDS, verifySessionToken, type BankSession } from "./session";

let secret: Uint8Array | null = null;
export function sessionSecret(): Uint8Array {
  return (secret ??= loadSessionSecret(process.env));
}

/** The verified session from the request cookie, or null. Throws only if SESSION_SECRET is missing. */
export function getBankSession(req: NextRequest): BankSession | null {
  return verifySessionToken(req.cookies.get(SESSION_COOKIE)?.value, sessionSecret());
}

/** https directly, or behind a proxy/tunnel that terminates TLS (Caddy, cloudflared). */
export function isHttps(req: NextRequest): boolean {
  const fwd = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  return req.nextUrl.protocol === "https:" || fwd === "https";
}

const cookieOptions = (req: NextRequest) =>
  ({ httpOnly: true, secure: isHttps(req), sameSite: "strict", path: "/api" }) as const;

export function setSessionCookie(res: NextResponse, req: NextRequest, token: string): void {
  res.cookies.set(SESSION_COOKIE, token, { ...cookieOptions(req), maxAge: SESSION_TTL_SECONDS });
}

export function clearSessionCookie(res: NextResponse, req: NextRequest): void {
  res.cookies.set(SESSION_COOKIE, "", { ...cookieOptions(req), maxAge: 0 });
}

/** Best-effort client address for rate limiting (headers set by the tunnel or Caddy; spoofable without one). */
export function clientKey(req: NextRequest): string {
  return (
    req.headers.get("cf-connecting-ip")?.trim() ||
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "local"
  );
}

/** Login attempts per client address: 30 per 10 minutes (successes count too). */
export const loginLimiter = createRateLimiter({ limit: 30, windowMs: 10 * 60_000 });
/**
 * Failed logins per username: 10 per 10 minutes. Only failures count, so demo rehearsals
 * (one login per "get slips" or /issuer issue) never lock the demo worker out.
 */
export const loginFailLimiter = createRateLimiter({ limit: 10, windowMs: 10 * 60_000 });
/** Issuance: 10 requests per 10 minutes per worker (each request may carry all 4 types). */
export const issueLimiter = createRateLimiter({ limit: 10, windowMs: 10 * 60_000 });
