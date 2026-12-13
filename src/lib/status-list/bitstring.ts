// Bitstring status list for revocation (§3, §7.6). Verifier downloads the whole
// list so the issuer never learns which slip is being checked.
// Bit order: index i is bit (7 - i % 8) of byte floor(i / 8), i.e. most significant
// bit first, as in the W3C Bitstring Status List. 1 = revoked.
import { fromB64u, toB64u } from "@/lib/crypto/encoding";

/** 131,072 bits = 16 KiB raw (W3C minimum, for herd privacy); gzips to a few hundred bytes when sparse. */
export const DEFAULT_LIST_BITS = 131_072;
/** Upper bound accepted by decompress, to refuse decompression bombs (8 MiB raw). */
export const MAX_LIST_BYTES = 8 * 1024 * 1024;

export function createList(size: number = DEFAULT_LIST_BITS): Uint8Array {
  if (!Number.isSafeInteger(size) || size <= 0 || size % 8 !== 0 || size / 8 > MAX_LIST_BYTES) {
    throw new RangeError(`status list size must be a positive multiple of 8 bits, at most ${MAX_LIST_BYTES * 8}`);
  }
  return new Uint8Array(size / 8);
}

/** Number of status entries (bits) in the list. */
export function listSize(list: Uint8Array): number {
  return list.length * 8;
}

function checkIndex(list: Uint8Array, index: number): void {
  if (!Number.isSafeInteger(index) || index < 0 || index >= list.length * 8) {
    throw new RangeError(`status index ${index} out of range [0, ${list.length * 8})`);
  }
}

export function setRevoked(list: Uint8Array, index: number): void {
  checkIndex(list, index);
  list[index >> 3] |= 0x80 >> (index & 7);
}

/** Throws RangeError for an index outside the list (verifiers should treat that as a failure). */
export function isRevoked(list: Uint8Array, index: number): boolean {
  checkIndex(list, index);
  return (list[index >> 3] & (0x80 >> (index & 7))) !== 0;
}

async function pipe(data: Uint8Array, stream: CompressionStream | DecompressionStream, limit: number): Promise<Uint8Array> {
  const reader = new Blob([data as Uint8Array<ArrayBuffer>]).stream().pipeThrough(stream).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      await reader.cancel();
      throw new RangeError("status list too large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

/** gzip (CompressionStream) then base64url: the published form of the list. */
export async function compress(list: Uint8Array): Promise<string> {
  return toB64u(await pipe(list, new CompressionStream("gzip"), Number.MAX_SAFE_INTEGER));
}

/** Inverse of compress. Throws on malformed input or a list over MAX_LIST_BYTES. */
export async function decompress(encoded: string): Promise<Uint8Array> {
  if (typeof encoded !== "string" || !/^[A-Za-z0-9_-]+$/.test(encoded)) throw new Error("status list is not base64url");
  const list = await pipe(fromB64u(encoded), new DecompressionStream("gzip"), MAX_LIST_BYTES);
  if (list.length === 0) throw new Error("status list is empty");
  return list;
}
