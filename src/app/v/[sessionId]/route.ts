// GET: wallet fetches the request. POST: wallet submits a presentation (§7.2-7.3).
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function GET(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}

export async function POST(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
