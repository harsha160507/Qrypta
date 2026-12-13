// Issue double-sealed slips to a holder (§7.1).
// Requires the mock bank login session (POST /api/bank/login): the worker id comes from
// that signed cookie, never from the body. Body: { holder: { ed25519, mldsa65 }, types }.
// Claim values come from the bank's own KYC record (mock data), never from the client.
// Rate limit: 10 requests per 10 minutes per worker, in memory (see session-server.ts).
import { NextResponse, type NextRequest } from "next/server";
import { readBodyCapped } from "@/lib/http/read-body";
import { getBankSession, issueLimiter } from "@/lib/bank/session-server";
import type { BankSession } from "@/lib/bank/session";
import { issuerKeys } from "@/lib/issuer/keys";
import { getWorker } from "@/lib/issuer/mock-workers";
import type { SlipStore } from "@/lib/slips/issue";
import { handleIssue } from "@/lib/slips/issue-handler";
import { MAX_ISSUE_REQUEST_BYTES } from "@/lib/slips/issue-request";
import { supabaseSlipStore } from "@/lib/slips/store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

// One store per server process, so the status list row is checked only once.
let store: SlipStore | null = null;

export async function POST(req: NextRequest) {
  let session: BankSession | null;
  try {
    session = getBankSession(req);
  } catch (e) {
    console.error("issue: session check failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "issuance failed" }, { status: 500, headers: NO_STORE });
  }
  // Check the session before reading the body.
  if (!session) return NextResponse.json({ error: "bank login required" }, { status: 401, headers: NO_STORE });
  // JSON only: a cross-site form post cannot set this without a CORS preflight.
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return NextResponse.json({ error: "content-type must be application/json" }, { status: 415, headers: NO_STORE });
  }

  const body = await readBodyCapped(req, MAX_ISSUE_REQUEST_BYTES);
  if (!body.ok) {
    return body.reason === "too_large"
      ? NextResponse.json({ error: "request body too large" }, { status: 413, headers: NO_STORE })
      : NextResponse.json({ error: "could not read request body" }, { status: 400, headers: NO_STORE });
  }
  const res = await handleIssue(
    body.text,
    {
      store: (store ??= supabaseSlipStore()),
      issuer: issuerKeys,
      workerClaims: (id) => getWorker(id)?.claims,
      allowIssue: (workerId) => issueLimiter.hit(workerId),
    },
    { workerId: session.sub },
  );
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
