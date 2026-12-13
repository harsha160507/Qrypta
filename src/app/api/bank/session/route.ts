// Who is logged in to the mock bank (the cookie is HttpOnly, so pages ask here).
import { NextResponse, type NextRequest } from "next/server";
import { getBankSession } from "@/lib/bank/session-server";
import { getWorker } from "@/lib/issuer/mock-workers";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

export async function GET(req: NextRequest) {
  try {
    const s = getBankSession(req);
    const worker = s && getWorker(s.sub);
    if (!s || !worker) return NextResponse.json({ error: "not logged in" }, { status: 401, headers: NO_STORE });
    return NextResponse.json({ workerId: s.sub, displayName: worker.displayName, expiresAt: s.exp }, { headers: NO_STORE });
  } catch (e) {
    console.error("bank session check failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "session check unavailable" }, { status: 500, headers: NO_STORE });
  }
}
