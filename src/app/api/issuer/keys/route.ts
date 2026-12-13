// Issuer public keys (Ed25519 + ML-DSA-65), cached by verifiers.
import { NextResponse } from "next/server";
export const runtime = "nodejs";

export async function GET(_req: Request) {
  return NextResponse.json({ error: "not implemented" }, { status: 501 });
}
