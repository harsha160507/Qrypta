// Publish the bitstring status list (§7.6): the whole list, gzip (CompressionStream) then
// base64url, MSB-first (W3C Bitstring Status List). Verifiers download all of it, so the
// issuer never learns which slip is being checked. A slip's status.list is the list id
// ("1"); this app is the issuer, so it resolves to /api/status-list/{id} on this origin.
// Cached for a few seconds only, so a revoke shows up in the demo almost at once.
import { NextResponse, type NextRequest } from "next/server";
import { clientKey } from "@/lib/http/client-key";
import { LIST_ID_RE, STATUS_LIST_MAX_AGE_SECONDS } from "@/lib/status-list/publish";
import { issuerGlobals } from "@/lib/slips/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };
type Ctx = { params: Promise<{ listId: string }> };

export async function GET(req: NextRequest, ctx: Ctx) {
  const { listId } = await ctx.params;
  if (!LIST_ID_RE.test(listId)) return NextResponse.json({ error: "no such status list" }, { status: 404, headers: NO_STORE });
  const g = issuerGlobals();
  if (!g.statusLimiter.hit(clientKey(req))) return NextResponse.json({ error: "too many requests" }, { status: 429, headers: NO_STORE });
  try {
    const list = await g.publisher.get(listId);
    if (!list) return NextResponse.json({ error: "no such status list" }, { status: 404, headers: NO_STORE });
    return NextResponse.json(
      // The issuer id comes straight from env: no secret key is loaded to serve a public list.
      { issuer: process.env.ISSUER_ID?.trim() || null, listId: list.id, size: list.size, encoding: "gzip+base64url", bitOrder: "msb-first", encodedList: list.encodedList },
      { headers: { "Cache-Control": `public, max-age=${STATUS_LIST_MAX_AGE_SECONDS}` } },
    );
  } catch (e) {
    console.error("status list unavailable:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "status list unavailable" }, { status: 500, headers: NO_STORE });
  }
}
