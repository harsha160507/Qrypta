// List alerts for the operator dashboard.
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function GET(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
