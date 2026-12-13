// Monthly job: re-issue income slip with the new month, revoke old (§7.1a).
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function POST(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
