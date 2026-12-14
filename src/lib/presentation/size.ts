// Byte sizes of slips and presentations, for the "why not in the QR" point (§7.2): the QR
// holds only a link, because one presentation is several times what the largest QR holds.
// Pure: measured from the real objects (UTF-8 bytes of the JSON as sent), nothing hard-coded
// except the QR limit. Browser and Node.
import { canonicalize } from "@/lib/crypto/canonical";
import type { Slip } from "@/lib/types/slip";

/** Largest QR code (version 40, error correction L) in byte mode: 2,953 bytes. */
export const QR_MAX_BYTES = 2953;

const enc = new TextEncoder();

/** UTF-8 byte length of a string. */
export const utf8Length = (s: string): number => enc.encode(s).length;

/** UTF-8 byte length of `JSON.stringify(v)`: what fetch sends for a JSON body. */
export const jsonBytes = (v: unknown): number => utf8Length(JSON.stringify(v) ?? "");

/** Raw bytes a base64url string (no padding) decodes to; 0 for absent. */
export function b64uDecodedBytes(s: string | undefined): number {
  if (!s) return 0;
  return Math.floor((s.length * 6) / 8);
}

/** How many of the largest QR codes `bytes` would need (one decimal). */
export function qrMultiple(bytes: number): number {
  return Math.round((bytes / QR_MAX_BYTES) * 10) / 10;
}

export interface SlipSizes {
  /** Canonical JSON of the signed body (the exact bytes both seals sign). */
  body: number;
  /** Raw signature bytes (Ed25519 64, ML-DSA-65 3,309); 0 if the seal is missing. */
  sealEd25519: number;
  sealMldsa65: number;
  /** Raw holder public key bytes in `sub` (Ed25519 32, ML-DSA-65 1,952). */
  holderEd25519: number;
  holderMldsa65: number;
  /** All encoded disclosures (base64url), as stored. */
  disclosures: number;
  disclosureCount: number;
  /** The whole slip as stored and sent (JSON). */
  slip: number;
}

export function slipSizes(slip: Slip): SlipSizes {
  return {
    body: utf8Length(canonicalize(slip.body)),
    sealEd25519: b64uDecodedBytes(slip.seal.ed25519),
    sealMldsa65: b64uDecodedBytes(slip.seal.mldsa65),
    holderEd25519: b64uDecodedBytes(slip.body.sub.ed25519),
    holderMldsa65: b64uDecodedBytes(slip.body.sub.mldsa65),
    disclosures: slip.disclosures.reduce((n, d) => n + utf8Length(d), 0),
    disclosureCount: slip.disclosures.length,
    slip: jsonBytes(slip),
  };
}

/** "980 B", "1,952 B", "19.8 KB" (1 KB = 1,000 bytes, like the QR limit is counted). */
export function formatBytes(n: number): string {
  if (n < 10_000) return `${n.toLocaleString("en-US")} B`;
  return `${(n / 1000).toFixed(1)} KB`;
}

/** One line for the screen: "19.8 KB = 6.7× what one QR can hold (2,953 B)". */
export function qrComparison(bytes: number): string {
  return `${formatBytes(bytes)} = ${qrMultiple(bytes)}× what one QR can hold (${formatBytes(QR_MAX_BYTES)})`;
}
