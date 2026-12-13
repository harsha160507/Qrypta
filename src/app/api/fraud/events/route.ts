// Accept a verification event, run fraud rules (§7.4-7.5).
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function POST(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
