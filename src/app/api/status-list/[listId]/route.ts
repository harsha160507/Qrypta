// Publish the compressed bitstring status list (§7.6).
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function GET(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
