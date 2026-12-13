// The logged-in worker's slips as the bank records them (for the /issuer revoke list):
// ids, types, status index, dates, revoked/superseded. No claim values exist server-side.
// Needs the worker's bank login session.
import { NextResponse, type NextRequest } from "next/server";
import { getBankSession } from "@/lib/bank/session-server";
import { NO_STORE } from "@/lib/http/bank-route";
import { handleListSlips } from "@/lib/slips/revoke-handler";
import { issuerGlobals } from "@/lib/slips/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  let workerId: string | null;
  try {
    workerId = getBankSession(req)?.sub ?? null;
  } catch (e) {
    console.error("slips: session check failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "could not list slips" }, { status: 500, headers: NO_STORE });
  }
  if (!workerId) return NextResponse.json({ error: "bank login required" }, { status: 401, headers: NO_STORE });
  const g = issuerGlobals();
  if (!g.listLimiter.hit(workerId)) return NextResponse.json({ error: "too many requests" }, { status: 429, headers: NO_STORE });
  const res = await handleListSlips({ registry: g.registry }, { workerId });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
