// Liveness check for the dev server and the HTTPS tunnel.
import { NextResponse } from "next/server";
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json({ ok: true, phase: 4 });
}
