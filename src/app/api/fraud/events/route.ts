// The fraud-log operator's intake for EXTERNAL member verifiers (§7.4-7.5): one verification
// event, already fingerprinted by the verifier. Scored against that fingerprint's recent
// history; an alert is written at score >= 70. This app's own /verify flow does not use this
// route: /v/{id} records its events in process (fraud/server.ts).
// Auth: Authorization: Bearer <FRAUD_MEMBER_TOKEN> (one shared member token in the demo;
// unset or shorter than 32 chars = disabled, 503). 503 -> 429 -> 401 -> 415 -> 413 -> 400.
// The limiter runs before the token check so failed guesses count. Never cached.
import { NextResponse, type NextRequest } from "next/server";
import { checkEventAccess, handlePostEvent, MAX_EVENT_BYTES } from "@/lib/fraud/handlers";
import { fraudGlobals } from "@/lib/fraud/server";
import { clientKey } from "@/lib/http/client-key";
import { readBodyCapped } from "@/lib/http/read-body";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

export async function POST(req: NextRequest) {
  const g = fraudGlobals();
  const memberToken = process.env.FRAUD_MEMBER_TOKEN || undefined;
  const auth = req.headers.get("authorization");
  // Rate limit and auth before reading the body.
  const denied = checkEventAccess(auth, { memberToken, allow: () => g.eventLimiter.hit(clientKey(req)) });
  if (denied) return NextResponse.json(denied.body, { status: denied.status, headers: NO_STORE });
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return NextResponse.json({ error: "content-type must be application/json" }, { status: 415, headers: NO_STORE });
  }
  const body = await readBodyCapped(req, MAX_EVENT_BYTES);
  if (!body.ok) {
    return body.reason === "too_large"
      ? NextResponse.json({ error: "event too large" }, { status: 413, headers: NO_STORE })
      : NextResponse.json({ error: "could not read request body" }, { status: 400, headers: NO_STORE });
  }
  const res = await handlePostEvent(body.text, auth, { store: g.store, memberToken, sweep: g.sweep });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
