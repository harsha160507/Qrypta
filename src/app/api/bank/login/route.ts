// Mock bank login (phase 3). Body: { username, password }. On success sets the HttpOnly,
// SameSite=Strict, signed session cookie that POST /api/issue requires. A real bank would
// use its own net-banking login and OTP here; no new KYC either way.
import { NextResponse, type NextRequest } from "next/server";
import { readBodyCapped } from "@/lib/http/read-body";
import { createSessionToken } from "@/lib/bank/session";
import { clientKey, loginFailLimiter, loginLimiter, sessionSecret, setSessionCookie } from "@/lib/bank/session-server";
import { checkBankLogin, getWorker } from "@/lib/issuer/mock-workers";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };
const fail = (error: string, status: number) => NextResponse.json({ error }, { status, headers: NO_STORE });

export async function POST(req: NextRequest) {
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return fail("content-type must be application/json", 415);
  }
  const body = await readBodyCapped(req, 1024);
  if (!body.ok) return fail(body.reason === "too_large" ? "request body too large" : "could not read request body", body.reason === "too_large" ? 413 : 400);
  let json: unknown;
  try {
    json = JSON.parse(body.text);
  } catch {
    return fail("body must be JSON", 400);
  }
  const { username, password } = (json && typeof json === "object" ? json : {}) as Record<string, unknown>;

  // Per-address limit first (counts every attempt), then the per-username failure limit,
  // which only failed logins feed.
  if (!loginLimiter.hit(`ip:${clientKey(req)}`)) return fail("too many login attempts; try again later", 429);
  const userKey = typeof username === "string" ? `u:${username.slice(0, 64).toLowerCase()}` : "u:?";
  if (loginFailLimiter.blocked(userKey)) return fail("too many failed logins; try again later", 429);

  const workerId = checkBankLogin(username, password);
  if (!workerId) {
    loginFailLimiter.hit(userKey);
    return fail("wrong username or password", 401);
  }

  try {
    const { token, session } = createSessionToken(workerId, sessionSecret());
    const worker = getWorker(workerId)!;
    const res = NextResponse.json(
      { workerId, displayName: worker.displayName, expiresAt: session.exp },
      { headers: NO_STORE },
    );
    setSessionCookie(res, req, token);
    return res;
  } catch (e) {
    console.error("bank login failed:", e instanceof Error ? e.message : e);
    return fail("login unavailable", 500);
  }
}
