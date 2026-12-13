// Issue double-sealed slips to a holder (§7.1).
// Body: { workerId, holder: { ed25519, mldsa65 }, types: [...] }. Claim values come
// from the bank's own KYC record (mock data), never from the client.
//
// TODO(phase 3): gate this route behind the wallet's mock bank login: take workerId
// from the login session instead of the body, and rate-limit issuance per session/IP.
// Until then anyone can obtain the demo worker's slips bound to keys of their choice.
import { NextResponse } from "next/server";
import { readBodyCapped } from "@/lib/http/read-body";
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

export async function POST(req: Request) {
  const body = await readBodyCapped(req, MAX_ISSUE_REQUEST_BYTES);
  if (!body.ok) {
    return body.reason === "too_large"
      ? NextResponse.json({ error: "request body too large" }, { status: 413, headers: NO_STORE })
      : NextResponse.json({ error: "could not read request body" }, { status: 400, headers: NO_STORE });
  }
  const res = await handleIssue(body.text, {
    store: (store ??= supabaseSlipStore()),
    issuer: issuerKeys,
    workerClaims: (id) => getWorker(id)?.claims,
  });
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
