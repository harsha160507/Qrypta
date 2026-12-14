// Adversarial checks for phase 3 (wallet, bank session, issue gating, service worker).
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { canonicalize } from "@/lib/crypto/canonical";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";
import { generateHybridKeys, hybridVerify, hybridVerifyDetailed, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { createSessionToken, SESSION_TTL_SECONDS, verifySessionToken } from "@/lib/bank/session";
import { createRateLimiter } from "@/lib/http/rate-limit";
import { checkBankLogin } from "@/lib/issuer/mock-workers";
import { getWorker } from "@/lib/issuer/mock-workers";
import { handleIssue, type IssueDeps } from "@/lib/slips/issue-handler";
import { parseIssueRequest } from "@/lib/slips/issue-request";
import { issueSlips, type SlipStore } from "@/lib/slips/issue";
import { checkSlip, type IssuerInfo } from "@/lib/slips/check";
import { HYBRID_ALG, type Slip } from "@/lib/types/slip";
import { DecryptError } from "@/lib/wallet/crypto";
import { HOLDER_ED25519_KEY, HOLDER_SECRET_KEY, META_KEY, SLIP_PREFIX, memoryKV, type WalletMeta } from "@/lib/wallet/storage";
import { listSlips, saveSlips, setupWallet, unlockWithPin, unlockWithPrf, WrongPinError } from "@/lib/wallet/vault";

const IT = 1_000;
const PIN = "135791";

const issuer = generateHybridKeys();
const issuerInfo: IssuerInfo = { issuer: "did:web:issuer.qrypta.local", alg: HYBRID_ALG, keys: publicKeysToB64u(issuer.pk) as IssuerInfo["keys"] };

async function issueTo(holder: { ed25519: string; mldsa65: string }, ttlSeconds = 3600): Promise<Slip[]> {
  let next = 0;
  const store: SlipStore = {
    allocateStatusIndexes: async (n) => Array.from({ length: n }, () => ({ list: "1", index: next++ })),
    insertSlips: async () => {},
  };
  const claims = getWorker("ravi")!.claims;
  return issueSlips(
    { holder, now: new Date(), slips: (["AgeOver18", "BankAccountVerified"] as const).map((type) => ({ type, claims: claims[type], ttlSeconds })) },
    { store, issuer: { id: issuerInfo.issuer, sk: issuer.sk } },
  );
}

const slipKeys = (kv: ReturnType<typeof memoryKV>) => [...kv.dump().keys()].filter((k) => k.startsWith(SLIP_PREFIX)).sort();

describe("vault tampering (AAD binding, swapped records)", () => {
  it("two slip ciphertexts swapped between record names fail to decrypt", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    await saveSlips(kv, w, await issueTo(w.holder.publicKeys));
    const [a, b] = slipKeys(kv);
    const m = kv.dump();
    const va = m.get(a);
    m.set(a, m.get(b));
    m.set(b, va);
    await expect(listSlips(kv, w)).rejects.toBeInstanceOf(DecryptError);
  });

  it("a slip ciphertext copied over holder:secret breaks unlock", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    await saveSlips(kv, w, await issueTo(w.holder.publicKeys));
    kv.dump().set(HOLDER_SECRET_KEY, kv.dump().get(slipKeys(kv)[0]));
    await expect(unlockWithPin(kv, PIN)).rejects.toBeInstanceOf(DecryptError);
  });

  it("the PIN-wrapped DEK moved into the passkey slot does not open (and vice versa)", async () => {
    const kv = memoryKV();
    const prfOutput = crypto.getRandomValues(new Uint8Array(32));
    await setupWallet(kv, PIN, { iterations: IT, prf: { credentialId: "aWQ", prfSalt: new Uint8Array(32), prfOutput } });
    const meta = kv.dump().get(META_KEY) as WalletMeta;
    const swapped: WalletMeta = {
      ...meta,
      pin: { ...meta.pin, wrappedDek: meta.passkey!.wrappedDek },
      passkey: { ...meta.passkey!, wrappedDek: meta.pin.wrappedDek },
    };
    kv.dump().set(META_KEY, swapped);
    await expect(unlockWithPin(kv, PIN)).rejects.toBeInstanceOf(WrongPinError);
    await expect(unlockWithPrf(kv, prfOutput)).rejects.toBeInstanceOf(DecryptError);
  });

  it("changed PBKDF2 salt or iterations in meta give WrongPinError, never a wrong key", async () => {
    const kv = memoryKV();
    await setupWallet(kv, PIN, { iterations: IT });
    const meta = kv.dump().get(META_KEY) as WalletMeta;
    kv.dump().set(META_KEY, { ...meta, pin: { ...meta.pin, iterations: IT + 1 } });
    await expect(unlockWithPin(kv, PIN)).rejects.toBeInstanceOf(WrongPinError);
    const salt = new Uint8Array(meta.pin.salt);
    salt[0] ^= 1;
    kv.dump().set(META_KEY, { ...meta, pin: { ...meta.pin, salt } });
    await expect(unlockWithPin(kv, PIN)).rejects.toBeInstanceOf(WrongPinError);
    kv.dump().set(META_KEY, meta);
    await expect(unlockWithPin(kv, PIN)).resolves.toBeTruthy();
  });

  it("a flipped ciphertext bit or a changed IV in a slip record is detected", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    await saveSlips(kv, w, await issueTo(w.holder.publicKeys));
    const k = slipKeys(kv)[0];
    const rec = kv.dump().get(k) as { v: 1; iv: Uint8Array; ct: Uint8Array };
    const ct = new Uint8Array(rec.ct);
    ct[5] ^= 0x80;
    kv.dump().set(k, { ...rec, ct });
    await expect(listSlips(kv, w)).rejects.toBeInstanceOf(DecryptError);
    const iv = new Uint8Array(rec.iv);
    iv[0] ^= 1;
    kv.dump().set(k, { ...rec, iv });
    await expect(listSlips(kv, w)).rejects.toBeInstanceOf(DecryptError);
    kv.dump().set(k, { ...rec, iv: rec.iv.slice(0, 8) }); // malformed record
    await expect(listSlips(kv, w)).rejects.toBeInstanceOf(DecryptError);
  });

  it("a record sealed by another wallet's data key, under a valid name, is rejected", async () => {
    const kvA = memoryKV();
    const kvB = memoryKV();
    const a = await setupWallet(kvA, PIN, { iterations: IT });
    const b = await setupWallet(kvB, PIN, { iterations: IT });
    await saveSlips(kvB, b, await issueTo(b.holder.publicKeys));
    const k = slipKeys(kvB)[0];
    kvA.dump().set(k, kvB.dump().get(k)); // same record name, foreign DEK
    await expect(listSlips(kvA, a)).rejects.toBeInstanceOf(DecryptError);
  });

  it("another wallet's Ed25519 CryptoKey swapped in is caught at unlock", async () => {
    const kvA = memoryKV();
    const kvB = memoryKV();
    await setupWallet(kvA, PIN, { iterations: IT });
    await setupWallet(kvB, PIN, { iterations: IT });
    kvA.dump().set(HOLDER_ED25519_KEY, kvB.dump().get(HOLDER_ED25519_KEY));
    await expect(unlockWithPin(kvA, PIN)).rejects.toThrow(/does not match/);
  });

  it("a slip whose sub matches only one of the two holder keys is refused", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const other = publicKeysToB64u(generateHybridKeys().pk) as { ed25519: string; mldsa65: string };
    const half = await issueTo({ ed25519: w.holder.publicKeys.ed25519, mldsa65: other.mldsa65 });
    await expect(saveSlips(kv, w, half)).rejects.toThrow(/not bound/);
    expect(slipKeys(kv)).toHaveLength(0);
  });

  it("re-saving the same slips stores nothing new", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const slips = await issueTo(w.holder.publicKeys);
    expect(await saveSlips(kv, w, slips)).toBe(2);
    expect(await saveSlips(kv, w, [...slips, ...slips])).toBe(0);
    expect(slipKeys(kv)).toHaveLength(2);
  });

  it("listSlips ignores a stored (wrong) id and recomputes it", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const slips = await issueTo(w.holder.publicKeys);
    await saveSlips(kv, w, slips.map((s) => ({ ...s, id: "forged" })));
    const listed = await listSlips(kv, w);
    expect(listed.map((s) => s.id).sort()).toEqual(slips.map((s) => s.id).sort());
  });

  it("setup refuses to overwrite an existing wallet", async () => {
    const kv = memoryKV();
    await setupWallet(kv, PIN, { iterations: IT });
    await expect(setupWallet(kv, PIN, { iterations: IT })).rejects.toThrow(/already exists/);
  });
});

describe("holder seal from the real wallet signer", () => {
  it("each half alone, swapped halves, or a seal for another message fail hybridVerify", async () => {
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const pk = w.holder.publicKeys;
    const msg = utf8("nonce-1|verifier-A");
    const s = await w.holder.sign(msg);
    expect(hybridVerify(msg, s, pk)).toBe(true);
    const other = await w.holder.sign(utf8("nonce-2|verifier-A"));
    expect(hybridVerify(msg, { ed25519: s.ed25519, mldsa65: other.mldsa65 }, pk)).toBe(false);
    expect(hybridVerify(msg, { ed25519: other.ed25519, mldsa65: s.mldsa65 }, pk)).toBe(false);
    expect(hybridVerify(msg, { ed25519: s.ed25519 } as never, pk)).toBe(false);
    expect(hybridVerify(msg, { mldsa65: s.mldsa65 } as never, pk)).toBe(false);
    const edBad = fromB64u(s.ed25519);
    edBad[63] ^= 1;
    expect(hybridVerify(msg, { ...s, ed25519: toB64u(edBad) }, pk)).toBe(false);
    const pqBad = fromB64u(s.mldsa65!);
    pqBad[100] ^= 1;
    expect(hybridVerify(msg, { ...s, mldsa65: toB64u(pqBad) }, pk)).toBe(false);
    // Another wallet's keys do not verify it.
    const kv2 = memoryKV();
    const w2 = await setupWallet(kv2, PIN, { iterations: IT });
    expect(hybridVerify(msg, s, w2.holder.publicKeys)).toBe(false);
  });

  it("hybridVerifyDetailed.valid always equals hybridVerify", async () => {
    const msg = utf8("x");
    const kv = memoryKV();
    const w = await setupWallet(kv, PIN, { iterations: IT });
    const s = await w.holder.sign(msg);
    const cases = [s, { ...s, mldsa65: undefined }, { ...s, ed25519: "" }, { ed25519: s.ed25519, mldsa65: "AAAA" }, null as never];
    for (const c of cases) {
      expect(hybridVerifyDetailed(msg, c as never, w.holder.publicKeys).valid).toBe(hybridVerify(msg, c as never, w.holder.publicKeys));
    }
  });
});

describe("checkSlip edge cases", () => {
  it("right keys but another iss, or a dropped disclosure, fail", async () => {
    const h = publicKeysToB64u(generateHybridKeys().pk) as Required<IssuerInfo["keys"]>;
    const [slip] = await issueTo(h);
    expect(checkSlip(slip, issuerInfo, { holder: h }).ok).toBe(true);
    expect(checkSlip(slip, { ...issuerInfo, issuer: "did:web:evil" }).sealsOk).toBe(false);
    const bank = (await issueTo(h))[1];
    expect(bank.disclosures.length).toBeGreaterThan(1);
    expect(checkSlip({ ...bank, disclosures: bank.disclosures.slice(1) }, issuerInfo).disclosuresOk).toBe(false);
  });

  it("a repeated disclosure in place of a missing one fails disclosuresOk", async () => {
    const h = publicKeysToB64u(generateHybridKeys().pk) as Required<IssuerInfo["keys"]>;
    const bank = (await issueTo(h))[1];
    const dup = [bank.disclosures[0], ...bank.disclosures.slice(0, -1)];
    expect(checkSlip({ ...bank, disclosures: dup }, issuerInfo).disclosuresOk).toBe(false);
  });

  it("a slip already past exp is flagged expired and not ok", async () => {
    const h = publicKeysToB64u(generateHybridKeys().pk) as Required<IssuerInfo["keys"]>;
    const [slip] = await issueTo(h, 60);
    const later = new Date(slip.body.exp * 1000);
    const c = checkSlip(slip, issuerInfo, { holder: h, now: later });
    expect(c.expired).toBe(true);
    expect(c.ok).toBe(false);
  });

  it("a body re-signed by a different issuer key set fails against the published keys", async () => {
    const h = publicKeysToB64u(generateHybridKeys().pk) as Required<IssuerInfo["keys"]>;
    const [slip] = await issueTo(h);
    const rogue = generateHybridKeys();
    const { hybridSign } = await import("@/lib/crypto/hybrid");
    const forged: Slip = { ...slip, seal: hybridSign(utf8(canonicalize(slip.body)), rogue.sk) };
    const c = checkSlip(forged, issuerInfo, { holder: h });
    expect(c.sealsOk).toBe(false);
    expect(c.seals).toEqual({ ed25519: false, mldsa65: false });
  });
});

describe("session token forgery", () => {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const now = new Date("2026-12-13T10:00:00Z");
  const t = Math.floor(now.getTime() / 1000);
  /** Build a correctly MACed token with an arbitrary payload (attacker who knows the secret / server bug). */
  const signRaw = (version: string, payload: unknown) => {
    const signed = `${version}.${toB64u(utf8(typeof payload === "string" ? payload : JSON.stringify(payload)))}`;
    return `${signed}.${toB64u(hmac(sha256, secret, utf8(signed)))}`;
  };

  it("exp pushed later without a new MAC is rejected", () => {
    const { token } = createSessionToken("ravi", secret, now);
    const [v, p, m] = token.split(".");
    const s = JSON.parse(new TextDecoder().decode(fromB64u(p)));
    const forged = `${v}.${toB64u(utf8(JSON.stringify({ ...s, exp: s.exp + 86400 })))}.${m}`;
    expect(verifySessionToken(forged, secret, now)).toBeNull();
  });

  it("version prefix changes are rejected even with a matching MAC", () => {
    const body = { sub: "ravi", sid: "abc", iat: t, exp: t + 60 };
    expect(verifySessionToken(signRaw("v1", body), secret, now)).not.toBeNull();
    expect(verifySessionToken(signRaw("v2", body), secret, now)).toBeNull();
    expect(verifySessionToken(signRaw("V1", body), secret, now)).toBeNull();
    const { token } = createSessionToken("ravi", secret, now);
    expect(verifySessionToken("v2" + token.slice(2), secret, now)).toBeNull();
  });

  it("validly MACed but semantically bad payloads are rejected", () => {
    const ok = { sub: "ravi", sid: "abc", iat: t, exp: t + 60 };
    expect(verifySessionToken(signRaw("v1", { ...ok, exp: ok.iat + SESSION_TTL_SECONDS + 1 }), secret, now)).toBeNull(); // lifetime too long
    expect(verifySessionToken(signRaw("v1", { ...ok, iat: t + 120, exp: t + 180 }), secret, now)).toBeNull(); // future iat
    expect(verifySessionToken(signRaw("v1", { ...ok, exp: t }), secret, now)).toBeNull(); // exp == now
    expect(verifySessionToken(signRaw("v1", { ...ok, sub: "../admin" }), secret, now)).toBeNull();
    expect(verifySessionToken(signRaw("v1", { ...ok, sub: "Ravi" }), secret, now)).toBeNull();
    expect(verifySessionToken(signRaw("v1", { ...ok, sid: "a b" }), secret, now)).toBeNull();
    expect(verifySessionToken(signRaw("v1", { ...ok, exp: String(ok.exp) }), secret, now)).toBeNull();
    expect(verifySessionToken(signRaw("v1", { ...ok, iat: 1.5 }), secret, now)).toBeNull();
    expect(verifySessionToken(signRaw("v1", "not json"), secret, now)).toBeNull();
    expect(verifySessionToken(signRaw("v1", "null"), secret, now)).toBeNull();
    expect(verifySessionToken(signRaw("v1", [ok]), secret, now)).toBeNull();
  });

  it("verified session carries only the known fields", () => {
    const s = verifySessionToken(signRaw("v1", { sub: "ravi", sid: "abc", iat: t, exp: t + 60, admin: true }), secret, now);
    expect(s).toEqual({ sub: "ravi", sid: "abc", iat: t, exp: t + 60 });
  });

  it("odd inputs return null and never throw", () => {
    for (const x of [undefined, null, "", ".", "..", "v1..", "v1.a.b", "v1.@@.@@", "x".repeat(600), 42 as never, {} as never]) {
      expect(verifySessionToken(x as never, secret, now)).toBeNull();
    }
  });

  it("an extra trailing-bit spelling of the MAC is rejected (string compare)", () => {
    const { token } = createSessionToken("ravi", secret, now);
    const [v, p, m] = token.split(".");
    // 32-byte MAC = 43 chars; the last char carries 2 unused bits. Flip one: same bytes, different string.
    const alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const i = alph.indexOf(m.at(-1)!);
    const alt = alph[i ^ 1];
    expect(verifySessionToken(`${v}.${p}.${m.slice(0, -1)}${alt}`, secret, now)).toBeNull();
  });
});

describe("mock bank login", () => {
  it("rejects near misses, wrong types and overlong input", () => {
    expect(checkBankLogin("ravi", "pune-gig-2026")).toBe("ravi");
    for (const [u, p] of [
      ["Ravi", "pune-gig-2026"],
      ["ravi", "pune-gig-2026 "],
      ["ravi\u0000pune-gig-2026", ""],
      ["ravi", ""],
      ["", ""],
      ["ravi", "x".repeat(10_000)],
    ] as const) {
      expect(checkBankLogin(u, p)).toBeNull();
    }
    expect(checkBankLogin(["ravi"], "pune-gig-2026")).toBeNull();
    expect(checkBankLogin("ravi", undefined)).toBeNull();
  });
});

describe("rate limiter windows", () => {
  it("resets exactly at windowMs, keys are independent", () => {
    let t = 1_000;
    const rl = createRateLimiter({ limit: 2, windowMs: 100, now: () => t });
    expect([rl.hit("a"), rl.hit("a"), rl.hit("a")]).toEqual([true, true, false]);
    expect(rl.hit("b")).toBe(true);
    t += 99;
    expect(rl.hit("a")).toBe(false);
    t += 1;
    expect(rl.hit("a")).toBe(true);
  });

  it("refused hits still count (no reset by hammering) and a full table shares one overflow bucket until windows expire", () => {
    let t = 0;
    const rl = createRateLimiter({ limit: 1, windowMs: 100, now: () => t, maxKeys: 2 });
    rl.hit("a");
    rl.hit("b");
    expect(rl.hit("x")).toBe(true); // overflow bucket
    expect(rl.hit("c")).toBe(false); // overflow bucket used up
    for (let i = 0; i < 5; i++) rl.hit("a");
    t = 50;
    expect(rl.hit("a")).toBe(false);
    t = 100;
    expect(rl.hit("c")).toBe(true);
  });
});

describe("issue request and handler gating", () => {
  const holder = publicKeysToB64u(generateHybridKeys().pk) as { ed25519: string; mldsa65: string };
  const deps = (over: Partial<IssueDeps> = {}): IssueDeps => ({
    store: {
      allocateStatusIndexes: async (n) => Array.from({ length: n }, (_, i) => ({ list: "1", index: i })),
      insertSlips: async () => {},
    },
    issuer: () => ({ id: issuerInfo.issuer, sk: issuer.sk }),
    workerClaims: (id) => getWorker(id)?.claims,
    ...over,
  });

  it("rejects extra fields anywhere; income slips only with a well-formed coversThrough", () => {
    expect(parseIssueRequest({ holder, types: ["AgeOver18"] }).ok).toBe(true);
    expect(parseIssueRequest({ holder, types: ["AgeOver18"], workerId: "ravi" }).ok).toBe(false);
    expect(parseIssueRequest({ holder, types: ["AgeOver18"], claims: {} }).ok).toBe(false);
    expect(parseIssueRequest({ holder: { ...holder, name: "x" }, types: ["AgeOver18"] }).ok).toBe(false);
    expect(parseIssueRequest({ holder, types: ["IncomeRecordFY"] }).ok).toBe(true); // phase 5
    expect(parseIssueRequest({ holder, types: ["IncomeRecordFY"], coversThrough: "2026-1" }).ok).toBe(false);
    expect(parseIssueRequest({ holder, types: ["AgeOver18"], coversThrough: "2026-10" }).ok).toBe(false);
    expect(parseIssueRequest({ holder, types: ["AgeOver18", "AgeOver18"] }).ok).toBe(false);
    expect(parseIssueRequest({ holder, types: "AgeOver18" }).ok).toBe(false);
    expect(parseIssueRequest({ holder: { ed25519: holder.ed25519 }, types: ["AgeOver18"] }).ok).toBe(false); // classical-only holder
    expect(parseIssueRequest(JSON.parse(`{"holder":${JSON.stringify(holder)},"types":["AgeOver18"],"__proto__":{"x":1}}`)).ok).toBe(false);
  });

  it("malformed requests do not consume the per-worker issue budget", async () => {
    const rl = createRateLimiter({ limit: 1, windowMs: 60_000, now: () => 0 });
    const d = deps({ allowIssue: (w) => rl.hit(w) });
    for (let i = 0; i < 5; i++) expect((await handleIssue("{bad", d, { workerId: "ravi" })).status).toBe(400);
    expect((await handleIssue(JSON.stringify({ holder, types: ["AgeOver18"] }), d, { workerId: "ravi" })).status).toBe(200);
    expect((await handleIssue(JSON.stringify({ holder, types: ["AgeOver18"] }), d, { workerId: "ravi" })).status).toBe(429);
  });

  it("401 comes before any parsing, even for oversized bodies", async () => {
    const r = await handleIssue("x".repeat(100_000), deps(), null);
    expect(r.status).toBe(401);
  });
});

describe("service worker never caches /api/ or /v/", () => {
  type Handler = (e: unknown) => void;
  function loadSw() {
    const handlers: Record<string, Handler> = {};
    const puts: string[] = [];
    const cache = { put: async (r: { url: string } | string) => { puts.push(typeof r === "string" ? r : r.url); }, addAll: async () => {} };
    const ctx = {
      self: {
        location: { origin: "https://app.example" },
        addEventListener: (n: string, h: Handler) => (handlers[n] = h),
        skipWaiting: async () => {},
        clients: { claim: async () => {} },
      },
      caches: { open: async () => cache, match: async () => undefined, keys: async () => [], delete: async () => true },
      fetch: async () => ({ ok: true, type: "basic", clone() { return this; } }),
      URL,
      Promise,
    };
    runInNewContext(readFileSync("public/sw.js", "utf8"), ctx);
    return { fetch: handlers.fetch, puts };
  }
  const event = (url: string, mode = "cors", method = "GET") => {
    let responded = false;
    return { e: { request: { url, mode, method }, respondWith: () => { responded = true; } }, responded: () => responded };
  };

  it("does not intercept /api/ or /v/ requests, including navigations", () => {
    const sw = loadSw();
    for (const p of ["/api/status-list/1", "/api/issuer/keys", "/v/abc", "/api/issue"]) {
      for (const mode of ["cors", "navigate", "no-cors"]) {
        const ev = event(`https://app.example${p}`, mode);
        sw.fetch(ev.e);
        expect(ev.responded(), `${mode} ${p}`).toBe(false);
      }
    }
  });

  it("ignores non-GET and cross-origin requests; handles /wallet navigation and static assets", () => {
    const sw = loadSw();
    const post = event("https://app.example/wallet", "navigate", "POST");
    sw.fetch(post.e);
    expect(post.responded()).toBe(false);
    const xo = event("https://evil.example/_next/static/a.js");
    sw.fetch(xo.e);
    expect(xo.responded()).toBe(false);
    const nav = event("https://app.example/wallet", "navigate");
    sw.fetch(nav.e);
    expect(nav.responded()).toBe(true);
    const st = event("https://app.example/_next/static/chunks/a.js");
    sw.fetch(st.e);
    expect(st.responded()).toBe(true);
  });
});
