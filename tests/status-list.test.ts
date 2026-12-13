import { describe, it, expect } from "vitest";
import {
  createList,
  setRevoked,
  isRevoked,
  compress,
  decompress,
  listSize,
  DEFAULT_LIST_BITS,
} from "@/lib/status-list/bitstring";
import { toB64u, utf8 } from "@/lib/crypto/encoding";

describe("bitstring status list", () => {
  it("creates an all-clear list of the default size", () => {
    const list = createList();
    expect(listSize(list)).toBe(DEFAULT_LIST_BITS);
    expect(list.length).toBe(DEFAULT_LIST_BITS / 8);
    expect(isRevoked(list, 0)).toBe(false);
    expect(isRevoked(list, DEFAULT_LIST_BITS - 1)).toBe(false);
  });

  it("sets and checks individual bits without touching neighbours", () => {
    const list = createList(64);
    setRevoked(list, 9);
    expect(isRevoked(list, 9)).toBe(true);
    expect(isRevoked(list, 8)).toBe(false);
    expect(isRevoked(list, 10)).toBe(false);
    expect(list[1]).toBe(0b01000000); // MSB-first within each byte
    setRevoked(list, 9); // idempotent
    expect(list[1]).toBe(0b01000000);
  });

  it("status bits round-trip through compress/decompress", async () => {
    const list = createList();
    const revoked = [0, 1, 7, 8, 42, 1000, 65_535, DEFAULT_LIST_BITS - 1];
    for (const i of revoked) setRevoked(list, i);
    const encoded = await compress(list);
    expect(encoded).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(encoded.length).toBeLessThan(2000); // sparse 16 KiB list compresses well
    const back = await decompress(encoded);
    expect(back).toEqual(list);
    for (const i of revoked) expect(isRevoked(back, i)).toBe(true);
    for (const i of [2, 9, 43, 65_534]) expect(isRevoked(back, i)).toBe(false);
  });

  it("out-of-range or invalid index is rejected", () => {
    const list = createList(16);
    for (const i of [-1, 16, 1e9, 1.5, Number.NaN, Infinity]) {
      expect(() => isRevoked(list, i)).toThrow(RangeError);
      expect(() => setRevoked(list, i)).toThrow(RangeError);
    }
    expect(list.every((b) => b === 0)).toBe(true);
  });

  it("invalid sizes are rejected", () => {
    for (const s of [0, -8, 7, 12.5, Number.NaN]) expect(() => createList(s)).toThrow(RangeError);
  });

  it("malformed compressed input is rejected", async () => {
    await expect(decompress("")).rejects.toThrow();
    await expect(decompress("not base64!")).rejects.toThrow();
    await expect(decompress(toB64u(utf8("plain text, not gzip")))).rejects.toThrow();
  });
});
