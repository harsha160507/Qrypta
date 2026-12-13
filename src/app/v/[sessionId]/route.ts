// Wallet <-> verifier session (§7.2-7.3). The QR holds only https://<host>/v/{sessionId}.
// GET  JSON: the request (verifier, nonce, required facts). A browser navigation (a phone's
//      camera app opening the link) is redirected to /wallet?request=/v/{id} instead.
// POST the presentation; verified in order by presentation/verify.ts. Single use.
// Never cached (no-store here; public/sw.js skips /v/ too).
import { NextResponse, type NextRequest } from "next/server";
import { fraudGlobals } from "@/lib/fraud/server";
import { clientKey } from "@/lib/http/client-key";
import { readBodyCapped } from "@/lib/http/read-body";
import { issuerPublicInfo } from "@/lib/issuer/keys";
import { MAX_PRESENTATION_BYTES, SESSION_ID_RE } from "@/lib/presentation/request";
import { handleGetRequest, handlePresent } from "@/lib/presentation/session-handler";
import { presentationGlobals } from "@/lib/presentation/session-server";
import { issuerGlobals } from "@/lib/slips/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };
type Ctx = { params: Promise<{ sessionId: string }> };

export async function GET(req: NextRequest, ctx: Ctx) {
  const { sessionId } = await ctx.params;
  const accept = req.headers.get("accept") ?? "";
  if (accept.includes("text/html") && !accept.includes("application/json") && SESSION_ID_RE.test(sessionId)) {
    // Relative Location: correct behind the tunnel or Caddy whatever Host the app sees.
    return new Response(null, { status: 303, headers: { Location: `/wallet?request=${encodeURIComponent(`/v/${sessionId}`)}`, ...NO_STORE } });
  }
  const g = presentationGlobals();
  if (!g.readLimiter.hit(clientKey(req))) return NextResponse.json({ error: "too many requests" }, { status: 429, headers: NO_STORE });
  const res = handleGetRequest(sessionId, { store: g.store });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}

export async function POST(req: NextRequest, ctx: Ctx) {
  const { sessionId } = await ctx.params;
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return NextResponse.json({ error: "content-type must be application/json" }, { status: 415, headers: NO_STORE });
  }
  const body = await readBodyCapped(req, MAX_PRESENTATION_BYTES);
  if (!body.ok) {
    return body.reason === "too_large"
      ? NextResponse.json({ error: "presentation too large" }, { status: 413, headers: NO_STORE })
      : NextResponse.json({ error: "could not read request body" }, { status: 400, headers: NO_STORE });
  }
  const g = presentationGlobals();
  const res = await handlePresent(sessionId, body.text, {
    store: g.store,
    issuer: issuerPublicInfo, // public keys only
    allow: () => g.presentLimiter.hit(clientKey(req)),
    // Status list: whole list (the payload /api/status-list/{id} serves), decompressed, bit
    // checked; 5 s timeout. Any failure fails closed as "revoked".
    isRevoked: issuerGlobals().isRevoked,
    // Fraud log: one fingerprinted event per slip, scored; the summary goes to the verifier's poll.
    fraud: fraudGlobals().record,
  });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
