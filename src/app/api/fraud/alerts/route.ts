// Operator dashboard data (§7.4-7.5): newest alerts with the rule(s) that fired and the log
// row that raised each, plus the newest log rows. Pseudonymous only: a shortened fingerprint,
// verifier, category, time, result, city + its source. No claim values, names or slip ids.
// Auth: Authorization: Bearer <OPERATOR_TOKEN> (at least 32 chars; unset or short = 503, in
// dev too). 503 -> 429 -> 401. The limiter (600 per 10 min per address) runs before the
// token check so guesses are throttled. Never cached.
import { NextResponse, type NextRequest } from "next/server";
import { checkOperatorAccess, handleListAlerts } from "@/lib/fraud/handlers";
import { fraudGlobals } from "@/lib/fraud/server";
import { clientKey } from "@/lib/http/client-key";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

export async function GET(req: NextRequest) {
  const g = fraudGlobals();
  const denied = checkOperatorAccess(req.headers.get("authorization"), {
    operatorToken: process.env.OPERATOR_TOKEN || undefined,
    allow: () => g.readLimiter.hit(clientKey(req)),
  });
  if (denied) return NextResponse.json(denied.body, { status: denied.status, headers: NO_STORE });
  const res = await handleListAlerts({ store: g.store });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
