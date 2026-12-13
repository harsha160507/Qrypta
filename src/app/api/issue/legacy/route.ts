// DEMO SEED (phase 7): recreate "last year's" classical-only slips (alg "Ed25519", bound to an
// Ed25519-only holder key) so the wallet can show the upgrade without KYC. Body:
// { holder: { ed25519 }, types }. Bank login required; shares the /api/issue rate limit.
// Verifiers reject these slips; only POST /api/reissue accepts them. See lib/slips/legacy.ts.
import { type NextRequest, NextResponse } from "next/server";
import { issueLimiter } from "@/lib/bank/session-server";
import { NO_STORE, readBankJson } from "@/lib/http/bank-route";
import { issuerKeys } from "@/lib/issuer/keys";
import { getWorker } from "@/lib/issuer/mock-workers";
import { reissueGlobals } from "@/lib/reissue/server";
import { handleLegacyIssue, MAX_LEGACY_REQUEST_BYTES } from "@/lib/slips/legacy";
import { issuerGlobals } from "@/lib/slips/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const input = await readBankJson(req, MAX_LEGACY_REQUEST_BYTES, "legacy issue");
  if (!input.ok) return input.response;
  const res = await handleLegacyIssue(
    input.body,
    {
      store: issuerGlobals().store,
      issuer: issuerKeys,
      workerClaims: (id) => getWorker(id)?.claims,
      classicalCutoff: reissueGlobals().classicalCutoff,
      allow: (workerId) => issueLimiter.hit(workerId),
    },
    { workerId: input.session.sub },
  );
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
