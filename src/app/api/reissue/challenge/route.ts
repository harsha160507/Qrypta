// One-time nonce for slip upgrade: {nonce, expiresAt} (§7.7 step 2).
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function GET(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
