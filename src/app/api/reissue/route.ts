// Re-seal old slip under double seal without KYC (§7.7 steps 6-8).
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function POST(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
