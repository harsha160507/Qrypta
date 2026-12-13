import { describe, it, expect } from "vitest";
import {
  generateHybridKeys,
  hybridKeysFromSeeds,
  hybridSign,
  hybridVerify,
  publicKeysToB64u,
  generateHybridSeeds,
} from "@/lib/crypto/hybrid";
import { canonicalize } from "@/lib/crypto/canonical";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";
import type { Seal, SlipBody } from "@/lib/types/slip";

const issuer = generateHybridKeys();
const holder = generateHybridKeys();
const other = generateHybridKeys();

const body: SlipBody = {
  iss: "did:web:issuer.qrypta.local",
  sub: publicKeysToB64u(holder.pk),
  iat: 1_765_000_000,
  exp: 1_797_000_000,
  type: "AgeOver18",
  status: { list: "1", index: 42 },
  _sd: ["abc", "def"],
  alg: "Ed25519+ML-DSA-65",
};
const msg = utf8(canonicalize(body));
const seal = hybridSign(msg, issuer.sk);

function flipByte(sigB64u: string, i = 0): string {
  const b = fromB64u(sigB64u);
  b[i] ^= 0x01;
  return toB64u(b);
}

describe("hybrid double seal", () => {
  it("produces signatures of the expected sizes", () => {
    expect(fromB64u(seal.ed25519).length).toBe(64);
    expect(fromB64u(seal.mldsa65!).length).toBe(3309);
    expect(issuer.pk.mldsa65.length).toBe(1952);
  });

  it("sign then verify passes (bytes and base64url keys)", () => {
    expect(hybridVerify(msg, seal, issuer.pk)).toBe(true);
    expect(hybridVerify(msg, seal, publicKeysToB64u(issuer.pk))).toBe(true);
  });

  it("changing one byte of the body fails", () => {
    for (const i of [0, Math.floor(msg.length / 2), msg.length - 1]) {
      const m = msg.slice();
      m[i] ^= 0x01;
      expect(hybridVerify(m, seal, issuer.pk)).toBe(false);
    }
  });

  it("changing a field of the body fails", () => {
    const tampered = utf8(canonicalize({ ...body, type: "DrivingLicenceValid" }));
    expect(hybridVerify(tampered, seal, issuer.pk)).toBe(false);
    const extended = utf8(canonicalize({ ...body, exp: body.exp + 1 }));
    expect(hybridVerify(extended, seal, issuer.pk)).toBe(false);
  });

  it("dropping the ML-DSA-65 seal fails", () => {
    const { mldsa65: _drop, ...edOnly } = seal;
    expect(hybridVerify(msg, edOnly as Seal, issuer.pk)).toBe(false);
    expect(hybridVerify(msg, { ...seal, mldsa65: "" }, issuer.pk)).toBe(false);
  });

  it("dropping the Ed25519 seal fails", () => {
    expect(hybridVerify(msg, { mldsa65: seal.mldsa65 } as unknown as Seal, issuer.pk)).toBe(false);
    expect(hybridVerify(msg, { ...seal, ed25519: "" }, issuer.pk)).toBe(false);
  });

  it("corrupting the Ed25519 seal fails", () => {
    expect(hybridVerify(msg, { ...seal, ed25519: flipByte(seal.ed25519) }, issuer.pk)).toBe(false);
    expect(hybridVerify(msg, { ...seal, ed25519: flipByte(seal.ed25519, 63) }, issuer.pk)).toBe(false);
  });

  it("corrupting the ML-DSA-65 seal fails", () => {
    expect(hybridVerify(msg, { ...seal, mldsa65: flipByte(seal.mldsa65!) }, issuer.pk)).toBe(false);
    expect(hybridVerify(msg, { ...seal, mldsa65: flipByte(seal.mldsa65!, 2000) }, issuer.pk)).toBe(false);
  });

  it("swapping in a valid seal from another key fails", () => {
    const foreign = hybridSign(msg, other.sk);
    expect(hybridVerify(msg, { ...seal, ed25519: foreign.ed25519 }, issuer.pk)).toBe(false);
    expect(hybridVerify(msg, { ...seal, mldsa65: foreign.mldsa65 }, issuer.pk)).toBe(false);
  });

  it("wrong public key fails (either half)", () => {
    expect(hybridVerify(msg, seal, other.pk)).toBe(false);
    expect(hybridVerify(msg, seal, { ed25519: other.pk.ed25519, mldsa65: issuer.pk.mldsa65 })).toBe(false);
    expect(hybridVerify(msg, seal, { ed25519: issuer.pk.ed25519, mldsa65: other.pk.mldsa65 })).toBe(false);
  });

  it("legacy key without mldsa65 fails", () => {
    expect(hybridVerify(msg, seal, { ed25519: toB64u(issuer.pk.ed25519) })).toBe(false);
  });

  it("malformed or wrong-length input returns false without throwing", () => {
    const cases: Array<[Uint8Array, Seal, Parameters<typeof hybridVerify>[2]]> = [
      [msg, { ...seal, ed25519: seal.ed25519.slice(0, -2) }, issuer.pk],
      [msg, { ...seal, mldsa65: seal.mldsa65!.slice(0, -4) }, issuer.pk],
      [msg, { ...seal, ed25519: seal.ed25519 + "AA" }, issuer.pk],
      [msg, { ...seal, ed25519: "not base64url!!" }, issuer.pk],
      [msg, { ...seal, mldsa65: "%%%" }, issuer.pk],
      [msg, seal, { ed25519: issuer.pk.ed25519.slice(1), mldsa65: issuer.pk.mldsa65 }],
      [msg, seal, { ed25519: issuer.pk.ed25519, mldsa65: issuer.pk.mldsa65.slice(1) }],
      [msg, seal, { ed25519: "", mldsa65: "" }],
      [msg, seal, { ed25519: new Uint8Array(32).fill(0xff), mldsa65: issuer.pk.mldsa65 }],
      [msg, null as unknown as Seal, issuer.pk],
      [msg, seal, null as unknown as Parameters<typeof hybridVerify>[2]],
      ["hello" as unknown as Uint8Array, seal, issuer.pk],
      [msg, { ed25519: 5, mldsa65: {} } as unknown as Seal, issuer.pk],
    ];
    for (const [m, s, k] of cases) {
      expect(() => hybridVerify(m, s, k)).not.toThrow();
      expect(hybridVerify(m, s, k)).toBe(false);
    }
  });

  it("keys derive deterministically from seeds", () => {
    const seeds = generateHybridSeeds();
    const a = hybridKeysFromSeeds(seeds);
    const b = hybridKeysFromSeeds(seeds);
    expect(toB64u(a.pk.ed25519)).toBe(toB64u(b.pk.ed25519));
    expect(toB64u(a.pk.mldsa65)).toBe(toB64u(b.pk.mldsa65));
    expect(hybridVerify(msg, hybridSign(msg, a.sk), b.pk)).toBe(true);
    expect(() => hybridKeysFromSeeds({ ed25519: new Uint8Array(31), mldsa65: seeds.mldsa65 })).toThrow();
  });
});

describe("canonical JSON", () => {
  it("key order does not change the output", () => {
    expect(canonicalize({ b: 1, a: 2 })).toBe(canonicalize({ a: 2, b: 1 }));
    expect(canonicalize({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
  });

  it("nested key order does not change the output", () => {
    const x = { z: { y: 1, x: [{ q: 1, p: 2 }, 3] }, a: { c: null, b: "s" } };
    const y = { a: { b: "s", c: null }, z: { x: [{ p: 2, q: 1 }, 3], y: 1 } };
    expect(canonicalize(x)).toBe(canonicalize(y));
    expect(canonicalize(x)).toBe('{"a":{"b":"s","c":null},"z":{"x":[{"p":2,"q":1},3],"y":1}}');
  });

  it("array order still matters", () => {
    expect(canonicalize([1, 2])).not.toBe(canonicalize([2, 1]));
  });

  it("a reordered body verifies against the original seal", () => {
    const reordered = Object.fromEntries(Object.entries(body).reverse());
    expect(hybridVerify(utf8(canonicalize(reordered)), seal, issuer.pk)).toBe(true);
  });
});
