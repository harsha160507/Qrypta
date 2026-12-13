import "server-only";
// Shared front half of the bank-session JSON routes (/api/revoke, /api/income/refresh):
// session first (401 before reading the body), JSON content type only (415: a cross-site
// form cannot send it without a CORS preflight), capped body (413). Same order as /api/issue.
import { NextResponse, type NextRequest } from "next/server";
import { getBankSession } from "@/lib/bank/session-server";
import type { BankSession } from "@/lib/bank/session";
import { readBodyCapped } from "./read-body";

export const NO_STORE = { "Cache-Control": "no-store" };

export type BankJsonInput = { ok: true; session: BankSession; body: string } | { ok: false; response: NextResponse };

export async function readBankJson(req: NextRequest, maxBytes: number, what: string): Promise<BankJsonInput> {
  let session: BankSession | null;
  try {
    session = getBankSession(req);
  } catch (e) {
    console.error(`${what}: session check failed:`, e instanceof Error ? e.message : e);
    return { ok: false, response: NextResponse.json({ error: `${what} failed` }, { status: 500, headers: NO_STORE }) };
  }
  if (!session) return { ok: false, response: NextResponse.json({ error: "bank login required" }, { status: 401, headers: NO_STORE }) };
  if (!req.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
    return { ok: false, response: NextResponse.json({ error: "content-type must be application/json" }, { status: 415, headers: NO_STORE }) };
  }
  const body = await readBodyCapped(req, maxBytes);
  if (!body.ok) {
    return {
      ok: false,
      response:
        body.reason === "too_large"
          ? NextResponse.json({ error: "request body too large" }, { status: 413, headers: NO_STORE })
          : NextResponse.json({ error: "could not read request body" }, { status: 400, headers: NO_STORE }),
    };
  }
  return { ok: true, session, body: body.text };
}
