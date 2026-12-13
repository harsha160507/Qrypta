// Clear the mock bank session cookie. The token itself is stateless and stays valid
// until it expires (15 minutes); the cookie is the only copy the browser had.
import { NextResponse, type NextRequest } from "next/server";
import { clearSessionCookie } from "@/lib/bank/session-server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const res = NextResponse.json({ ok: true }, { headers: { "Cache-Control": "no-store" } });
  clearSessionCookie(res, req);
  return res;
}
