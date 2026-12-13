// Issue double-sealed slips to a holder (§7.1).
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function POST(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
