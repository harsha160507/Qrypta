// Issuer public keys (Ed25519 + ML-DSA-65), fetched and cached by verifiers.
import { NextResponse } from "next/server";
import { issuerPublicInfo } from "@/lib/issuer/keys";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    return NextResponse.json(issuerPublicInfo(), {
      // Public, rarely changing: verifiers and CDNs may cache for an hour.
      headers: { "Cache-Control": "public, max-age=3600" },
    });
  } catch (e) {
    console.error("issuer keys unavailable:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "issuer keys unavailable" }, { status: 500, headers: { "Cache-Control": "no-store" } });
  }
}
