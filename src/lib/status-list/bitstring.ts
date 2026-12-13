// Bitstring status list for revocation (§3, §7.6). Verifier downloads the whole
// list so the issuer never learns which slip is being checked.
export function createList(_size: number): Uint8Array {
  throw new Error("TODO");
}
export function setRevoked(_list: Uint8Array, _index: number): void {
  throw new Error("TODO");
}
export function isRevoked(_list: Uint8Array, _index: number): boolean {
  throw new Error("TODO");
}
export function compress(_list: Uint8Array): string {
  throw new Error("TODO: gzip + base64url");
}
export function decompress(_encoded: string): Uint8Array {
  throw new Error("TODO");
}
