// Monthly income slip refresh (§7.1a). Body: { slip: {body, seal}, coversThrough: <encoded
// disclosure> } (see slips/income-refresh.ts). Re-issues the slip one month further with a
// new status index and exp = end of next month, and revokes the old one (superseded_by).
// Needs the worker's bank login session. Rate limit: 10 per 10 minutes per worker.
// In production this would run as a scheduled job after each month closes; the demo
// triggers it from the wallet.
import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { NO_STORE, readBankJson } from "@/lib/http/bank-route";
import { issuerKeys } from "@/lib/issuer/keys";
import { getWorkerIncome } from "@/lib/issuer/mock-transactions";
import { handleIncomeRefresh, MAX_REFRESH_REQUEST_BYTES } from "@/lib/slips/income-refresh";
import { issuerGlobals } from "@/lib/slips/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const input = await readBankJson(req, MAX_REFRESH_REQUEST_BYTES, "refresh");
  if (!input.ok) return input.response;
  const g = issuerGlobals();
  const res = await handleIncomeRefresh(
    input.body,
    {
      store: g.store,
      registry: g.registry,
      issuer: issuerKeys,
      workerIncome: getWorkerIncome,
      allow: (workerId) => g.refreshLimiter.hit(workerId),
      onRevoked: (listId) => g.publisher.invalidate(listId),
    },
    { workerId: input.session.sub },
  );
  return NextResponse.json(res.body, { status: res.status, headers: NO_STORE });
}
