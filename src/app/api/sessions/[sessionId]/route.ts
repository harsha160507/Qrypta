// Verifier polls its session: pending / verifying / done (with the outcome) / expired.
// Needs the poll token from POST /api/sessions in the X-Poll-Token header, so someone who
// only saw the QR cannot read the shared facts.
import { NextResponse, type NextRequest } from "next/server";
import { clientKey } from "@/lib/http/client-key";
import { handlePollSession } from "@/lib/presentation/session-handler";
import { presentationGlobals } from "@/lib/presentation/session-server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

export async function GET(req: NextRequest, ctx: { params: Promise<{ sessionId: string }> }) {
  const { sessionId } = await ctx.params;
  const g = presentationGlobals();
  if (!g.readLimiter.hit(clientKey(req))) return NextResponse.json({ error: "too many requests" }, { status: 429, headers: NO_STORE });
  const res = handlePollSession(sessionId, req.headers.get("x-poll-token"), { store: g.store });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
