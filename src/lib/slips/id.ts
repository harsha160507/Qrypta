// Slip id: base64url(SHA-256(canonical body)). Derived from the signed body, so the
// issuer, wallet and verifier all compute the same id without it travelling separately
// (the fraud layer fingerprints it as HMAC(slipId)). Unique because every body carries
// its own status index. Safe for client and server.
import { sha256 } from "@noble/hashes/sha2.js";
import { canonicalize } from "@/lib/crypto/canonical";
import { toB64u, utf8 } from "@/lib/crypto/encoding";
import type { SlipBody } from "@/lib/types/slip";

export function slipIdFromBody(body: SlipBody): string {
  return toB64u(sha256(utf8(canonicalize(body))));
}
