// One-time nonce for a slip upgrade: {nonce, expiresAt} (§7.7 step 2). Single use, valid for
// 5 minutes, stored in reissue_nonces. No login: the upgrade request authenticates itself
// with the old holder key. Rate limits: 60 per 10 minutes per client address, then 3,000 per
// 10 minutes for all clients together (each call writes a database row). Both 429s carry
// Retry-After: the seconds until that limiter's window ends.
import { NextResponse, type NextRequest } from "next/server";
import { clientKey } from "@/lib/http/client-key";
import type { RateLimiter } from "@/lib/http/rate-limit";
import { reissueGlobals } from "@/lib/reissue/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

const tooMany = (error: string, limiter: RateLimiter, key: string) =>
  NextResponse.json(
    { error },
    { status: 429, headers: { ...NO_STORE, "Retry-After": String(Math.max(1, Math.ceil(limiter.retryAfterMs(key) / 1000))) } },
  );

export async function GET(req: NextRequest) {
  const g = reissueGlobals();
  const key = clientKey(req);
  if (!g.challengeLimiter.hit(key)) return tooMany("too many challenge requests; try again later", g.challengeLimiter, key);
  // Checked after the per-address limit, so one noisy address does not use up everyone's budget.
  if (!g.challengeGlobalLimiter.hit("all")) return tooMany("the bank is busy; try again in a few minutes", g.challengeGlobalLimiter, "all");
  try {
    return NextResponse.json(await g.challenge(), { headers: NO_STORE });
  } catch (e) {
    console.error("reissue challenge failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "could not create a challenge" }, { status: 500, headers: NO_STORE });
  }
}
