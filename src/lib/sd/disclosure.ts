// Salted-hash selective disclosure, SD-JWT style (§3, §7.1 step 2).
// disclosure = base64url(JSON [salt, name, value]); the slip body's `_sd` holds
// only base64url(SHA-256(disclosure)), so undisclosed claims stay hidden.
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import type { Disclosure } from "@/lib/types/slip";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";

export const SALT_BYTES = 16;

export function makeDisclosure(name: string, value: unknown): { encoded: string; hash: string } {
  if (typeof name !== "string" || name.length === 0) throw new Error("disclosure name must be a non-empty string");
  if (!isJsonValue(value)) throw new Error("disclosure value must be plain JSON (no undefined, NaN, Infinity, functions or BigInt)");
  const salt = toB64u(randomBytes(SALT_BYTES));
  const encoded = encodeDisclosure([salt, name, value]);
  return { encoded, hash: hashDisclosure(encoded) };
}

/** True if JSON.stringify would round-trip the value unchanged. */
function isJsonValue(v: unknown): boolean {
  if (v === null || typeof v === "string" || typeof v === "boolean") return true;
  if (typeof v === "number") return Number.isFinite(v);
  if (Array.isArray(v)) return v.every(isJsonValue);
  if (typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
    return Object.values(v as Record<string, unknown>).every(isJsonValue);
  }
  return false;
}

export function encodeDisclosure(d: Disclosure): string {
  return toB64u(utf8(JSON.stringify(d)));
}

/** Parse an encoded disclosure. Throws if it is not a well-formed [salt, name, value]. */
export function decodeDisclosure(encoded: string): Disclosure {
  if (typeof encoded !== "string" || !/^[A-Za-z0-9_-]+$/.test(encoded)) throw new Error("disclosure is not base64url");
  const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromB64u(encoded)));
  if (
    !Array.isArray(parsed) ||
    parsed.length !== 3 ||
    typeof parsed[0] !== "string" ||
    parsed[0].length === 0 ||
    typeof parsed[1] !== "string" ||
    parsed[1].length === 0
  ) {
    throw new Error("disclosure must be [salt, name, value]");
  }
  return parsed as Disclosure;
}

/** SHA-256 over the encoded disclosure string (its ASCII bytes), as base64url. */
export function hashDisclosure(encoded: string): string {
  return toB64u(sha256(utf8(encoded)));
}

/**
 * Check a disclosure against a slip body's `_sd`: well-formed and its hash listed.
 * Returns the decoded disclosure, or null if it is malformed or not in `_sd`.
 */
export function verifyDisclosure(encoded: string, sd: readonly string[]): Disclosure | null {
  try {
    const d = decodeDisclosure(encoded);
    return Array.isArray(sd) && sd.includes(hashDisclosure(encoded)) ? d : null;
  } catch {
    return null;
  }
}
