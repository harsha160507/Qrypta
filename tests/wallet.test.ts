import { describe, it, expect, beforeAll } from "vitest";
import { canonicalize } from "@/lib/crypto/canonical";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridVerify, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { issueSlips, type SlipStore } from "@/lib/slips/issue";
import { checkSlip, type IssuerInfo } from "@/lib/slips/check";
import { slipIdFromBody } from "@/lib/slips/id";
import { HYBRID_ALG, type Slip } from "@/lib/types/slip";
import { DecryptError, isSealed, kekFromPin, kekFromPrf, open, openJson, seal, sealJson } from "@/lib/wallet/crypto";
import { generateHolderKeys, holderSign, holderSigner } from "@/lib/wallet/keys";
import { HOLDER_ED25519_KEY, HOLDER_SECRET_KEY, META_KEY, SLIP_PREFIX, memoryKV, type WalletMeta } from "@/lib/wallet/storage";
import { addPasskey, listSlips, readMeta, saveSlips, setupWallet, unlockWithPin, unlockWithPrf, WrongPinError } from "@/lib/wallet/vault";
import { getWorker } from "@/lib/issuer/mock-workers";

// Low PBKDF2 count keeps tests fast; production uses PBKDF2_ITERATIONS (600,000).
const IT = 1_000;
const PIN = "246810";

const issuer = generateHybridKeys();
const issuerInfo: IssuerInfo = { issuer: "did:web:issuer.qrypta.local", alg: HYBRID_ALG, keys: publicKeysToB64u(issuer.pk) as IssuerInfo["keys"] };

async function issueTo(holder: { ed25519: string; mldsa65: string }): Promise<Slip[]> {
  let next = 0;
  const store: SlipStore = {
    allocateStatusIndexes: async (n) => Array.from({ length: n }, () => ({ list: "1", index: next++ })),
    insertSlips: async () => {},
  };
  const claims = getWorker("ravi")!.claims;
  return issueSlips(
    {
      holder,
      now: new Date(),
      slips: (["AgeOver18", "IdentityVerified", "BankAccountVerified"] as const).map((type) => ({ type, claims: claims[type], ttlSeconds: 3600 })),
    },
    { store, issuer: { id: issuerInfo.issuer, sk: issuer.sk } },
  );
}

describe("wallet crypto", () => {
  it("PIN-derived key encrypts and decrypts; a wrong PIN fails the tag check", async () => {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const k = await kekFromPin(PIN, salt, IT);
    const sealed = await seal(k, utf8("hello"), "t");
    expect(new TextDecoder().decode(await open(await kekFromPin(PIN, salt, IT), sealed, "t"))).toBe("hello");
    await expect(open(await kekFromPin("135790", salt, IT), sealed, "t")).rejects.toBeInstanceOf(DecryptError);
    // Same PIN, different salt: different key.
    await expect(open(await kekFromPin(PIN, crypto.getRandomValues(new Uint8Array(16)), IT), sealed, "t")).rejects.toBeInstanceOf(DecryptError);
  });

  it("derived keys are non-extractable", async () => {
    const k = await kekFromPin(PIN, new Uint8Array(16), IT);
    expect(k.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("raw", k)).rejects.toThrow();
  });

  it("refuses short PINs", async () => {
    await expect(kekFromPin("12345", new Uint8Array(16), IT)).rejects.toThrow(/at least 6/);
  });

  it("uses a fresh IV per record and binds ciphertext to its record name (AAD)", async () => {
    const k = await kekFromPrf(crypto.getRandomValues(new Uint8Array(32)), new Uint8Array(32));
    const a = await sealJson(k, { x: 1 }, "slip:a");
    const b = await sealJson(k, { x: 1 }, "slip:a");
    expect(a.iv).toHaveLength(12);
    expect(toB64u(a.iv)).not.toBe(toB64u(b.iv));
    expect(toB64u(a.ct)).not.toBe(toB64u(b.ct));
    expect(await openJson(k, a, "slip:a")).toEqual({ x: 1 });
    await expect(openJson(k, a, "slip:b")).rejects.toBeInstanceOf(DecryptError);
    const flipped = { ...a, ct: a.ct.slice() };
    flipped.ct[0] ^= 1;
    await expect(openJson(k, flipped, "slip:a")).rejects.toBeInstanceOf(DecryptError);
  });

  it("a different PRF output cannot decrypt", async () => {
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const sealed = await seal(await kekFromPrf(new Uint8Array(32).fill(7), salt), utf8("x"), "t");
    await expect(open(await kekFromPrf(new Uint8Array(32).fill(8), salt), sealed, "t")).rejects.toBeInstanceOf(DecryptError);
  });
});

describe("holder keys (WebCrypto Ed25519 + noble ML-DSA-65)", () => {
  let keys: Awaited<ReturnType<typeof generateHolderKeys>>;
  beforeAll(async () => {
    keys = await generateHolderKeys();
  });

  it("Ed25519 private key is a non-extractable CryptoKey", async () => {
    expect(keys.ed25519Private.extractable).toBe(false);
    expect(keys.ed25519Private.algorithm.name).toBe("Ed25519");
    await expect(crypto.subtle.exportKey("pkcs8", keys.ed25519Private)).rejects.toThrow();
  });

  it("holder seal verifies with hybridVerify", async () => {
    const msg = utf8("nonce|verifier-1");
    const sealOut = await holderSign(msg, keys.ed25519Private, fromB64u(keys.secret.mldsa65Sk));
    expect(hybridVerify(msg, sealOut, keys.secret.publicKeys)).toBe(true);
    expect(hybridVerify(utf8("nonce|verifier-2"), sealOut, keys.secret.publicKeys)).toBe(false);
  });

  it("fails if either half is corrupted or dropped", async () => {
    const msg = utf8("m");
    const s = await holderSign(msg, keys.ed25519Private, fromB64u(keys.secret.mldsa65Sk));
    const flip = (b64: string) => {
      const b = fromB64u(b64);
      b[5] ^= 1;
      return toB64u(b);
    };
    expect(hybridVerify(msg, { ...s, ed25519: flip(s.ed25519) }, keys.secret.publicKeys)).toBe(false);
    expect(hybridVerify(msg, { ...s, mldsa65: flip(s.mldsa65!) }, keys.secret.publicKeys)).toBe(false);
    expect(hybridVerify(msg, { ed25519: s.ed25519 }, keys.secret.publicKeys)).toBe(false);
  });

  it("holderSigner rejects a CryptoKey that does not match the stored public key", async () => {
    const other = await generateHolderKeys();
    await expect(holderSigner(other.ed25519Private, keys.secret)).rejects.toThrow(/does not match/);
  });

  it("a wiped signer refuses to sign", async () => {
    const s = await holderSigner(keys.ed25519Private, { ...keys.secret });
    expect(hybridVerify(utf8("a"), await s.sign(utf8("a")), s.publicKeys)).toBe(true);
    s.wipe();
    await expect(s.sign(utf8("a"))).rejects.toThrow(/locked/);
  });
});

describe("vault", () => {
  it("setup, lock, unlock with PIN; wrong PIN is WrongPinError", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    expect(w.dek.extractable).toBe(false);
    const again = await unlockWithPin(kv, PIN);
    expect(again.holder.publicKeys).toEqual(w.holder.publicKeys);
    await expect(unlockWithPin(kv, "999999")).rejects.toBeInstanceOf(WrongPinError);
    await expect(setupWallet(kv, PIN, { iterations: IT })).rejects.toThrow(/already exists/);
  });

  it("stores slips encrypted and lists them back, deduplicated, with recomputed ids", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const slips = await issueTo(w.holder.publicKeys);
    for (const s of slips) expect(checkSlip(s, issuerInfo, { holder: w.holder.publicKeys }).ok).toBe(true);
    expect(await saveSlips(kv, w, [{ ...slips[0], id: "forged" }, ...slips])).toBe(slips.length);
    expect(await saveSlips(kv, w, slips)).toBe(0);

    const back = await listSlips(kv, await unlockWithPin(kv, PIN));
    expect(back).toHaveLength(slips.length);
    for (const s of back) {
      expect(s.id).toBe(slipIdFromBody(s.body));
      expect(hybridVerify(utf8(canonicalize(s.body)), s.seal, issuerInfo.keys)).toBe(true);
    }
  });

  it("refuses slips bound to other holder keys", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const foreign = await issueTo(publicKeysToB64u(generateHybridKeys().pk) as { ed25519: string; mldsa65: string });
    await expect(saveSlips(kv, w, foreign)).rejects.toThrow(/not bound/);
  });

  it("IndexedDB holds only ciphertext for slips and the ML-DSA key", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const slips = await issueTo(w.holder.publicKeys);
    await saveSlips(kv, w, slips);

    const dump = kv.dump();
    // Allowed plaintext: meta (salts, iterations, wrapped DEK) and the CryptoKey handle.
    for (const [k, v] of dump) {
      if (k === META_KEY || k === HOLDER_ED25519_KEY) continue;
      expect(k === HOLDER_SECRET_KEY || k.startsWith(SLIP_PREFIX)).toBe(true);
      expect(isSealed(v)).toBe(true);
      expect(Object.keys(v as object).sort()).toEqual(["ct", "iv", "v"]);
    }
    expect([...dump.keys()].filter((k) => k.startsWith(SLIP_PREFIX))).toHaveLength(slips.length);
    expect(dump.get(HOLDER_ED25519_KEY)).toBeInstanceOf(CryptoKey);
    expect((dump.get(HOLDER_ED25519_KEY) as CryptoKey).extractable).toBe(false);
    const meta = dump.get(META_KEY) as WalletMeta;
    expect(Object.keys(meta).sort()).toEqual(["createdAt", "pin", "v"]);
    expect(isSealed(meta.pin.wrappedDek)).toBe(true);

    // Search every stored byte and string for plaintext slip material.
    const latin1 = (u: Uint8Array) => String.fromCharCode(...u);
    const flat: string[] = [];
    const walk = (v: unknown) => {
      if (v instanceof Uint8Array) flat.push(latin1(v), toB64u(v));
      else if (typeof v === "string" || typeof v === "number") flat.push(String(v));
      else if (Array.isArray(v)) v.forEach(walk);
      else if (v && typeof v === "object" && !(v instanceof CryptoKey)) Object.entries(v).forEach(([k, x]) => (flat.push(k), walk(x)));
    };
    for (const [k, v] of dump) (flat.push(k), walk(v));
    const all = flat.join("\n");
    const needles = [
      "Ravi",
      "XXXX4821",
      "4417",
      "aadhaarMasked",
      "ageOver18",
      "IdentityVerified",
      "AgeOver18",
      issuerInfo.issuer,
      w.holder.publicKeys.ed25519,
      w.holder.publicKeys.mldsa65.slice(0, 40),
      ...slips.flatMap((s) => [s.id, s.seal.ed25519, s.seal.mldsa65!.slice(0, 40), ...s.disclosures, ...s.body._sd]),
    ];
    for (const n of needles) expect(all.includes(n), `plaintext found: ${n.slice(0, 30)}`).toBe(false);
  });

  it("passkey PRF output unlocks the same wallet; a wrong PRF output does not", async () => {
    const kv = memoryKV();
    const prfOutput = crypto.getRandomValues(new Uint8Array(32));
    const prf = { credentialId: "Y3JlZA", prfSalt: crypto.getRandomValues(new Uint8Array(32)), prfOutput };
    const w = await setupWallet(kv, PIN, { iterations: IT, prf });
    const viaPrf = await unlockWithPrf(kv, prfOutput);
    expect(viaPrf.holder.publicKeys).toEqual(w.holder.publicKeys);
    await expect(unlockWithPrf(kv, crypto.getRandomValues(new Uint8Array(32)))).rejects.toBeInstanceOf(DecryptError);
    // The PIN still works on its own.
    expect((await unlockWithPin(kv, PIN)).holder.publicKeys).toEqual(w.holder.publicKeys);
  });

  it("a passkey can be added later with the PIN, not with a wrong PIN", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const prfOutput = crypto.getRandomValues(new Uint8Array(32));
    const prf = { credentialId: "Y3JlZA", prfSalt: new Uint8Array(32), prfOutput };
    await expect(addPasskey(kv, "000000", prf)).rejects.toBeInstanceOf(WrongPinError);
    expect((await readMeta(kv))?.passkey).toBeUndefined();
    await addPasskey(kv, PIN, prf);
    expect((await unlockWithPrf(kv, prfOutput)).holder.publicKeys).toEqual(w.holder.publicKeys);
  });
});

describe("checkSlip", () => {
  it("flags a tampered body, a wrong issuer key set, a foreign holder and expiry", async () => {
    const holder = publicKeysToB64u(generateHybridKeys().pk) as { ed25519: string; mldsa65: string };
    const [slip] = await issueTo(holder);
    expect(checkSlip(slip, issuerInfo, { holder }).ok).toBe(true);

    const tampered = checkSlip({ ...slip, body: { ...slip.body, exp: slip.body.exp + 1 } }, issuerInfo, { holder });
    expect(tampered.sealsOk).toBe(false);
    expect(tampered.seals).toEqual({ ed25519: false, mldsa65: false });

    const otherIssuer = { ...issuerInfo, keys: publicKeysToB64u(generateHybridKeys().pk) as IssuerInfo["keys"] };
    expect(checkSlip(slip, otherIssuer).ok).toBe(false);

    const halfSwapped = { ...issuerInfo, keys: { ...issuerInfo.keys, mldsa65: otherIssuer.keys.mldsa65 } };
    const half = checkSlip(slip, halfSwapped);
    expect(half.seals).toEqual({ ed25519: true, mldsa65: false });
    expect(half.sealsOk).toBe(false);

    expect(checkSlip({ ...slip, disclosures: slip.disclosures.slice(1) }, issuerInfo).disclosuresOk).toBe(false);
    expect(checkSlip(slip, issuerInfo, { holder: issuerInfo.keys }).boundToHolder).toBe(false);
    expect(checkSlip(slip, issuerInfo, { now: new Date(slip.body.exp * 1000) }).expired).toBe(true);
    expect(checkSlip({ ...slip, id: "forged" }, issuerInfo).id).toBe(slipIdFromBody(slip.body));
  });
});
