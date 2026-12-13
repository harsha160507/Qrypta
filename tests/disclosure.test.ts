import { describe, it, expect } from "vitest";
import {
  makeDisclosure,
  decodeDisclosure,
  encodeDisclosure,
  hashDisclosure,
  verifyDisclosure,
} from "@/lib/sd/disclosure";
import { fromB64u } from "@/lib/crypto/encoding";
import { sha256 } from "@noble/hashes/sha2.js";
import { toB64u, utf8 } from "@/lib/crypto/encoding";

describe("selective disclosure", () => {
  const d1 = makeDisclosure("ageOver18", true);
  const d2 = makeDisclosure("month_2026-11_band", "20k-25k");
  const sd = [d1.hash, d2.hash];

  it("encodes [salt, name, value] with a 16-byte salt", () => {
    const [salt, name, value] = decodeDisclosure(d2.encoded);
    expect(fromB64u(salt).length).toBe(16);
    expect(name).toBe("month_2026-11_band");
    expect(value).toBe("20k-25k");
  });

  it("hash is base64url SHA-256 of the encoded string", () => {
    expect(d1.hash).toBe(toB64u(sha256(utf8(d1.encoded))));
    expect(hashDisclosure(d1.encoded)).toBe(d1.hash);
  });

  it("uses a fresh salt each time", () => {
    const a = makeDisclosure("x", 1);
    const b = makeDisclosure("x", 1);
    expect(a.encoded).not.toBe(b.encoded);
    expect(a.hash).not.toBe(b.hash);
  });

  it("a disclosure's hash matches the hash in _sd", () => {
    expect(verifyDisclosure(d1.encoded, sd)).toEqual(decodeDisclosure(d1.encoded));
    expect(verifyDisclosure(d2.encoded, sd)?.[2]).toBe("20k-25k");
  });

  it("an edited disclosure (value, name or salt) does not match", () => {
    const [salt, name, value] = decodeDisclosure(d2.encoded);
    expect(verifyDisclosure(encodeDisclosure([salt, name, "50k+"]), sd)).toBeNull();
    expect(verifyDisclosure(encodeDisclosure([salt, "month_2026-10_band", value]), sd)).toBeNull();
    expect(verifyDisclosure(encodeDisclosure(["AAAAAAAAAAAAAAAAAAAAAA", name, value]), sd)).toBeNull();
    expect(verifyDisclosure(encodeDisclosure([salt, name, value]), sd)).not.toBeNull();
  });

  it("a disclosure not in _sd does not match", () => {
    expect(verifyDisclosure(makeDisclosure("ageOver18", true).encoded, sd)).toBeNull();
    expect(verifyDisclosure(d1.encoded, [])).toBeNull();
  });

  it("malformed disclosures are rejected", () => {
    const bad = [
      "",
      "not base64!",
      toB64u(utf8("not json")),
      toB64u(utf8(JSON.stringify(["salt", "name"]))),
      toB64u(utf8(JSON.stringify({ salt: "s", name: "n", value: 1 }))),
      toB64u(utf8(JSON.stringify([1, "name", 1]))),
    ];
    for (const b of bad) {
      expect(() => decodeDisclosure(b)).toThrow();
      expect(verifyDisclosure(b, [hashDisclosure(b)])).toBeNull();
    }
    expect(() => makeDisclosure("", 1)).toThrow();
  });

  it("rejects values JSON would silently change", () => {
    for (const v of [undefined, NaN, Infinity, () => 1, 1n, { a: undefined }, [NaN], new Date(0)]) {
      expect(() => makeDisclosure("x", v)).toThrow();
    }
    expect(() => makeDisclosure("x", { a: [1, "b", null, true, { c: 2 }] })).not.toThrow();
  });
});
