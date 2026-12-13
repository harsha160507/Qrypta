import { describe, it, expect } from "vitest";
import { loadIssuerKeys } from "@/lib/issuer/keys";
import { generateHybridSeeds, hybridKeysFromSeeds, hybridSign, hybridVerify } from "@/lib/crypto/hybrid";
import { toB64u, utf8 } from "@/lib/crypto/encoding";

const seeds = generateHybridSeeds();
const env = {
  ISSUER_ID: "did:web:issuer.qrypta.local",
  ISSUER_ED25519_SK: toB64u(seeds.ed25519),
  ISSUER_MLDSA65_SK: toB64u(seeds.mldsa65),
};

describe("loadIssuerKeys", () => {
  it("derives the same keys from the same seeds, every time", () => {
    const a = loadIssuerKeys(env);
    const b = loadIssuerKeys({ ...env });
    expect(a.publicKeys).toEqual(b.publicKeys);
    expect(a.sk.mldsa65).toEqual(b.sk.mldsa65);
    const direct = hybridKeysFromSeeds(seeds);
    expect(a.publicKeys.ed25519).toBe(toB64u(direct.pk.ed25519));
    expect(a.publicKeys.mldsa65).toBe(toB64u(direct.pk.mldsa65));
    expect(a.id).toBe(env.ISSUER_ID);
  });

  it("produces a working signing pair", () => {
    const k = loadIssuerKeys(env);
    const msg = utf8("hello");
    expect(hybridVerify(msg, hybridSign(msg, k.sk), k.publicKeys)).toBe(true);
  });

  it("changes when a seed changes", () => {
    const other = loadIssuerKeys({ ...env, ISSUER_MLDSA65_SK: toB64u(generateHybridSeeds().mldsa65) });
    expect(other.publicKeys.ed25519).toBe(loadIssuerKeys(env).publicKeys.ed25519);
    expect(other.publicKeys.mldsa65).not.toBe(loadIssuerKeys(env).publicKeys.mldsa65);
  });

  it("tolerates surrounding whitespace from .env files", () => {
    expect(loadIssuerKeys({ ...env, ISSUER_ED25519_SK: ` ${env.ISSUER_ED25519_SK}\n` }).publicKeys).toEqual(loadIssuerKeys(env).publicKeys);
  });

  it.each([
    ["missing ISSUER_ID", { ...env, ISSUER_ID: undefined }, /ISSUER_ID/],
    ["missing Ed25519 seed", { ...env, ISSUER_ED25519_SK: undefined }, /ISSUER_ED25519_SK is not set/],
    ["empty ML-DSA seed", { ...env, ISSUER_MLDSA65_SK: "" }, /ISSUER_MLDSA65_SK is not set/],
    ["non-base64url seed", { ...env, ISSUER_ED25519_SK: "abc+/def" }, /base64url/],
    ["short seed", { ...env, ISSUER_ED25519_SK: toB64u(new Uint8Array(31)) }, /32-byte/],
    ["long seed (full ML-DSA secret key)", { ...env, ISSUER_MLDSA65_SK: toB64u(new Uint8Array(4032)) }, /32-byte/],
  ])("rejects %s with a clear error", (_n, e, re) => {
    expect(() => loadIssuerKeys(e as Record<string, string | undefined>)).toThrow(re);
  });

  it("never echoes the secret in error messages", () => {
    const bad = toB64u(new Uint8Array(31).fill(7));
    try {
      loadIssuerKeys({ ...env, ISSUER_ED25519_SK: bad });
      expect.unreachable();
    } catch (e) {
      expect((e as Error).message).not.toContain(bad);
    }
  });
});
