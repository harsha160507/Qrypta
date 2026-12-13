// Operator dashboard data (§7.4-7.5): newest alerts with the rule(s) that fired and the log
// row that raised each, plus the newest log rows. Pseudonymous only: a shortened fingerprint,
// verifier, category, time, result, city + its source. No claim values, names or slip ids.
// Demo limitation: no operator login (the data holds no personal fields); rate limited.
import { NextResponse, type NextRequest } from "next/server";
import { handleListAlerts } from "@/lib/fraud/handlers";
import { fraudGlobals } from "@/lib/fraud/server";
import { clientKey } from "@/lib/http/client-key";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const g = fraudGlobals();
  const res = await handleListAlerts({ store: g.store, allow: () => g.readLimiter.hit(clientKey(req)) });
  return NextResponse.json(res.body, { status: res.status, headers: { "Cache-Control": "no-store" } });
}
