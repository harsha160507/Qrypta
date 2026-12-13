// Verifier creates a presentation session (§7.2 step 1). Body: { verifierId, required }.
// Returns the session id, the request path for the QR and a poll token for the result.
// Sessions live in memory for 5 minutes (presentation/session-server.ts).
import { NextResponse, type NextRequest } from "next/server";
import { clientKey } from "@/lib/http/client-key";
import { readBodyCapped } from "@/lib/http/read-body";
import { MAX_SESSION_REQUEST_BYTES } from "@/lib/presentation/request";
import { handleCreateSession } from "@/lib/presentation/session-handler";
import { presentationGlobals } from "@/lib/presentation/session-server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

export async function POST(req: NextRequest) {
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return NextResponse.json({ error: "content-type must be application/json" }, { status: 415, headers: NO_STORE });
  }
  const body = await readBodyCapped(req, MAX_SESSION_REQUEST_BYTES);
  if (!body.ok) {
    return body.reason === "too_large"
      ? NextResponse.json({ error: "request body too large" }, { status: 413, headers: NO_STORE })
      : NextResponse.json({ error: "could not read request body" }, { status: 400, headers: NO_STORE });
  }
  const g = presentationGlobals();
  const res = handleCreateSession(body.text, { store: g.store, allow: () => g.createLimiter.hit(clientKey(req)) });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
