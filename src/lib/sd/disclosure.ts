// Salted-hash selective disclosure, SD-JWT style (§3, §7.1 step 2).
import type { Disclosure } from "@/lib/types/slip";

export function makeDisclosure(_name: string, _value: unknown): { encoded: string; hash: string } {
  throw new Error("TODO: random 16-byte salt, base64url(JSON([salt,name,value])), SHA-256 -> base64url");
}

export function decodeDisclosure(_encoded: string): Disclosure {
  throw new Error("TODO");
}

export function hashDisclosure(_encoded: string): string {
  throw new Error("TODO: SHA-256(encoded) as base64url");
}
