// One-time nonce for a slip upgrade: {nonce, expiresAt} (§7.7 step 2). Single use, valid for
// 5 minutes, stored in reissue_nonces. No login: the upgrade request authenticates itself
// with the old holder key. Rate limit: 60 per 10 minutes per client address.
import { NextResponse, type NextRequest } from "next/server";
import { clientKey } from "@/lib/http/client-key";
import { reissueGlobals } from "@/lib/reissue/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

export async function GET(req: NextRequest) {
  const g = reissueGlobals();
  if (!g.challengeLimiter.hit(clientKey(req))) {
    return NextResponse.json({ error: "too many challenge requests; try again later" }, { status: 429, headers: NO_STORE });
  }
  try {
    return NextResponse.json(await g.challenge(), { headers: NO_STORE });
  } catch (e) {
    console.error("reissue challenge failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "could not create a challenge" }, { status: 500, headers: NO_STORE });
  }
}
