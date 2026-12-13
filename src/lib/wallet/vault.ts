// Wallet setup, unlock and encrypted slip storage (§7.1b). Pure logic over an injected
// KV store (IndexedDB in the browser, a Map in tests) and WebCrypto.
import { slipIdFromBody } from "@/lib/slips/id";
import type { Slip } from "@/lib/types/slip";
import { DecryptError, importDek, kekFromPin, kekFromPrf, open, openJson, PBKDF2_ITERATIONS, randomBytes, seal, sealJson } from "./crypto";
import { generateHolderKeys, generateLegacyKey, holderSigner, legacySigner, type HolderSecret, type HolderSigner, type LegacySigner } from "./keys";
import type { PrfMaterial } from "./passkey";
import { HOLDER_ED25519_KEY, HOLDER_SECRET_KEY, LEGACY_ED25519_KEY, LEGACY_PUBLIC_KEY, META_KEY, SLIP_PREFIX, type KV, type WalletMeta } from "./storage";
import { toB64u } from "@/lib/crypto/encoding";

/** An unlocked wallet. Lives in memory only; drop it (and call lock) to lock. */
export interface OpenWallet {
  /** Non-extractable AES-GCM data key. */
  dek: CryptoKey;
  holder: HolderSigner;
}

const AAD_DEK_PIN = "dek/pin";
const AAD_DEK_PASSKEY = "dek/passkey";

export class WrongPinError extends Error {
  constructor() {
    super("Wrong PIN");
    this.name = "WrongPinError";
  }
}

export async function readMeta(kv: KV): Promise<WalletMeta | undefined> {
  const m = await kv.get<WalletMeta>(META_KEY);
  return m && m.v === 1 ? m : undefined;
}

async function openWithDekBytes(kv: KV, dekRaw: Uint8Array): Promise<OpenWallet> {
  try {
    const dek = await importDek(dekRaw);
    const edPrivate = await kv.get<CryptoKey>(HOLDER_ED25519_KEY);
    const sealed = await kv.get(HOLDER_SECRET_KEY);
    if (!edPrivate || !sealed) throw new Error("wallet holder keys are missing");
    const secret = await openJson<HolderSecret>(dek, sealed as never, HOLDER_SECRET_KEY);
    return { dek, holder: await holderSigner(edPrivate, secret) };
  } finally {
    dekRaw.fill(0);
  }
}

/**
 * First run: random data key, wrapped under the PIN (and the passkey PRF output if given),
 * fresh hybrid holder keys. `meta` is written last, so an interrupted setup leaves no wallet.
 */
export async function setupWallet(
  kv: KV,
  pin: string,
  opts: { iterations?: number; prf?: PrfMaterial } = {},
): Promise<OpenWallet> {
  if (await readMeta(kv)) throw new Error("a wallet already exists on this device");
  for (const k of await kv.keys()) await kv.del(k); // leftovers of an interrupted setup

  const iterations = opts.iterations ?? PBKDF2_ITERATIONS;
  const dekRaw = randomBytes(32);
  const pinSalt = randomBytes(16);
  const meta: WalletMeta = {
    v: 1,
    createdAt: Date.now(),
    pin: { salt: pinSalt, iterations, wrappedDek: await seal(await kekFromPin(pin, pinSalt, iterations), dekRaw, AAD_DEK_PIN) },
  };
  if (opts.prf) meta.passkey = await wrapForPasskey(dekRaw, opts.prf);

  const dek = await importDek(dekRaw);
  const holder = await generateHolderKeys();
  await kv.set(HOLDER_ED25519_KEY, holder.ed25519Private);
  await kv.set(HOLDER_SECRET_KEY, await sealJson(dek, holder.secret, HOLDER_SECRET_KEY));
  holder.secret.mldsa65Sk = "";
  await kv.set(META_KEY, meta);
  return openWithDekBytes(kv, dekRaw);
}

async function wrapForPasskey(dekRaw: Uint8Array, prf: PrfMaterial): Promise<NonNullable<WalletMeta["passkey"]>> {
  const hkdfSalt = randomBytes(32);
  const kek = await kekFromPrf(prf.prfOutput, hkdfSalt);
  return { credentialId: prf.credentialId, prfSalt: prf.prfSalt, hkdfSalt, wrappedDek: await seal(kek, dekRaw, AAD_DEK_PASSKEY) };
}

async function dekFromPin(meta: WalletMeta, pin: string): Promise<Uint8Array> {
  const kek = await kekFromPin(pin, meta.pin.salt, meta.pin.iterations);
  try {
    return await open(kek, meta.pin.wrappedDek, AAD_DEK_PIN);
  } catch (e) {
    if (e instanceof DecryptError) throw new WrongPinError();
    throw e;
  }
}

export async function unlockWithPin(kv: KV, pin: string): Promise<OpenWallet> {
  const meta = await readMeta(kv);
  if (!meta) throw new Error("no wallet on this device");
  return openWithDekBytes(kv, await dekFromPin(meta, pin));
}

/** Unlock with the PRF output of the wallet passkey (see passkey.ts). */
export async function unlockWithPrf(kv: KV, prfOutput: Uint8Array): Promise<OpenWallet> {
  const meta = await readMeta(kv);
  if (!meta?.passkey) throw new Error("no passkey enrolled for this wallet");
  const kek = await kekFromPrf(prfOutput, meta.passkey.hkdfSalt);
  return openWithDekBytes(kv, await open(kek, meta.passkey.wrappedDek, AAD_DEK_PASSKEY));
}

/** Enrol (or replace) the passkey. Needs the PIN, because the data key is never kept in the clear. */
export async function addPasskey(kv: KV, pin: string, prf: PrfMaterial): Promise<void> {
  const meta = await readMeta(kv);
  if (!meta) throw new Error("no wallet on this device");
  const dekRaw = await dekFromPin(meta, pin);
  try {
    await kv.set(META_KEY, { ...meta, passkey: await wrapForPasskey(dekRaw, prf) } satisfies WalletMeta);
  } finally {
    dekRaw.fill(0);
  }
}

export async function removePasskey(kv: KV): Promise<void> {
  const meta = await readMeta(kv);
  if (meta?.passkey) {
    const { passkey: _drop, ...rest } = meta;
    await kv.set(META_KEY, rest satisfies WalletMeta);
  }
}

/** Decrypt every stored slip. A record that fails to decrypt is an error, not skipped silently. */
export async function listSlips(kv: KV, w: OpenWallet): Promise<Slip[]> {
  const out: Slip[] = [];
  for (const k of (await kv.keys()).filter((k) => k.startsWith(SLIP_PREFIX)).sort()) {
    const sealed = await kv.get(k);
    const slip = await openJson<Slip>(w.dek, sealed as never, k);
    out.push({ ...slip, id: slipIdFromBody(slip.body) }); // never trust a stored id
  }
  return out.sort((a, b) => a.body.iat - b.body.iat || a.body.type.localeCompare(b.body.type));
}

/**
 * Encrypt and store slips bound to this wallet's holder keys. Slips already held (same
 * recomputed id) are skipped. Returns how many were added. Seal checks are the caller's
 * job (slips/check.ts) before saving.
 */
export async function saveSlips(kv: KV, w: OpenWallet, slips: Slip[]): Promise<number> {
  const pk = w.holder.publicKeys;
  for (const slip of slips) {
    if (slip.body.sub?.ed25519 !== pk.ed25519 || slip.body.sub?.mldsa65 !== pk.mldsa65) {
      throw new Error(`slip ${slip.body.type} is not bound to this wallet's keys`);
    }
  }
  return storeNew(kv, w, slips);
}

async function storeNew(kv: KV, w: OpenWallet, slips: Slip[]): Promise<number> {
  const held = new Set((await listSlips(kv, w)).map((s) => s.id));
  let added = 0;
  for (const slip of slips) {
    const id = slipIdFromBody(slip.body);
    if (held.has(id)) continue;
    const k = `${SLIP_PREFIX}${toB64u(randomBytes(12))}`;
    await kv.set(k, await sealJson(w.dek, { id, body: slip.body, seal: slip.seal, disclosures: slip.disclosures } satisfies Slip, k));
    held.add(id);
    added++;
  }
  return added;
}

/**
 * Phase 7 demo: the old classical wallet key that legacy slips are bound to. Returns null if
 * the wallet has none and `create` is false. Its public key is stored encrypted.
 */
export async function legacyHolder(kv: KV, w: OpenWallet, opts: { create?: boolean } = {}): Promise<LegacySigner | null> {
  const handle = await kv.get<CryptoKey>(LEGACY_ED25519_KEY);
  const sealed = await kv.get(LEGACY_PUBLIC_KEY);
  if (handle && sealed) {
    const { ed25519 } = await openJson<{ ed25519: string }>(w.dek, sealed as never, LEGACY_PUBLIC_KEY);
    return legacySigner(handle, ed25519);
  }
  if (!opts.create) return null;
  const k = await generateLegacyKey();
  await kv.set(LEGACY_ED25519_KEY, k.privateKey);
  await kv.set(LEGACY_PUBLIC_KEY, await sealJson(w.dek, { ed25519: k.publicKey }, LEGACY_PUBLIC_KEY));
  return legacySigner(k.privateKey, k.publicKey);
}

/** Store legacy (alg "Ed25519") slips bound to the wallet's legacy key. Same rules as saveSlips. */
export async function saveLegacySlips(kv: KV, w: OpenWallet, legacy: LegacySigner, slips: Slip[]): Promise<number> {
  for (const slip of slips) {
    if (slip.body.alg !== "Ed25519" || slip.body.sub?.ed25519 !== legacy.publicKey || slip.body.sub.mldsa65 !== undefined) {
      throw new Error(`slip ${slip.body.type} is not a legacy slip bound to this wallet's old key`);
    }
  }
  return storeNew(kv, w, slips);
}

/** Delete the stored slip whose recomputed id is `id`. Returns true if one was removed. */
export async function removeSlip(kv: KV, w: OpenWallet, id: string): Promise<boolean> {
  for (const k of (await kv.keys()).filter((k) => k.startsWith(SLIP_PREFIX))) {
    const slip = await openJson<Slip>(w.dek, (await kv.get(k)) as never, k);
    if (slipIdFromBody(slip.body) === id) {
      await kv.del(k);
      return true;
    }
  }
  return false;
}

/** Delete everything: keys, slips, meta. The slips stay valid at the bank until revoked. */
export async function resetWallet(kv: KV): Promise<void> {
  for (const k of await kv.keys()) await kv.del(k);
}

export function lock(w: OpenWallet | null): void {
  w?.holder.wipe();
}
