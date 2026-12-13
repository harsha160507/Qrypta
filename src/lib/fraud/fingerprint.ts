// slipFingerprint = HMAC-SHA-256(slipId) under a key only member verifiers hold (§7.5).
export function slipFingerprint(_slipId: string, _key: string): string {
  throw new Error("TODO: @noble/hashes hmac(sha256, ...)");
}
