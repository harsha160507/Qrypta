// Revoke a slip (§7.6): flip its status bit (atomically, in SQL) so the next status list
// download shows it revoked. Body: { slipId }. Needs the worker's bank login session; only
// the worker's own slips (worker_ref) can be revoked, anything else is 404. Idempotent.
// Rate limit: 30 per 10 minutes per worker.
import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { NO_STORE, readBankJson } from "@/lib/http/bank-route";
import { handleRevoke, MAX_REVOKE_REQUEST_BYTES } from "@/lib/slips/revoke-handler";
import { issuerGlobals } from "@/lib/slips/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const input = await readBankJson(req, MAX_REVOKE_REQUEST_BYTES, "revoke");
  if (!input.ok) return input.response;
  const g = issuerGlobals();
  const res = await handleRevoke(
    input.body,
    {
      registry: g.registry,
      allow: (workerId) => g.revokeLimiter.hit(workerId),
      onRevoked: (listId) => g.publisher.invalidate(listId),
    },
    { workerId: input.session.sub },
  );
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
