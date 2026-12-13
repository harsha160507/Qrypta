// Upgrade a slip to the double seal and new hybrid holder keys, without KYC (§7.7 steps 6-8).
// Body: {request: {oldSlip, newHolderKeys, nonce, issuerId, timestamp}, sigOld, sigNew}; see
// lib/reissue/message.ts for the signed bytes and lib/reissue/handler.ts for the checks.
// No bank login: the old holder key authorises it. Rate limit: 30 per 10 minutes per address.
import { NextResponse, type NextRequest } from "next/server";
import { clientKey } from "@/lib/http/client-key";
import { readBodyCapped } from "@/lib/http/read-body";
import { issuerKeys } from "@/lib/issuer/keys";
import { handleReissue, MAX_REISSUE_REQUEST_BYTES } from "@/lib/reissue/handler";
import { mockNotify, reissueGlobals } from "@/lib/reissue/server";
import { issuerGlobals } from "@/lib/slips/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

export async function POST(req: NextRequest) {
  // JSON only: a cross-site form post cannot set this without a CORS preflight.
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return NextResponse.json({ error: "content-type must be application/json" }, { status: 415, headers: NO_STORE });
  }
  const body = await readBodyCapped(req, MAX_REISSUE_REQUEST_BYTES);
  if (!body.ok) {
    return body.reason === "too_large"
      ? NextResponse.json({ error: "request body too large" }, { status: 413, headers: NO_STORE })
      : NextResponse.json({ error: "could not read request body" }, { status: 400, headers: NO_STORE });
  }
  const r = reissueGlobals();
  const g = issuerGlobals();
  const key = clientKey(req);
  const res = await handleReissue(body.text, {
    store: g.store,
    registry: g.registry,
    issuer: issuerKeys,
    consumeNonce: (nonce, now) => r.nonces.consume(nonce, now),
    classicalCutoff: r.classicalCutoff,
    allow: () => r.reissueLimiter.hit(key),
    onRevoked: (listId) => g.publisher.invalidate(listId),
    notify: mockNotify,
  });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
