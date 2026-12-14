// Phase 9 adversarial tests (tester pass): demo reset edge cases, the Supabase reset store
// against a fake client, the demo-reset CLI against a fake PostgREST server, size maths edge
// cases, the tamper demo on legacy and income slips, and presentationBytes bookkeeping.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn } from "node:child_process";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { generateHybridKeys, hybridSign, hybridVerify, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { canonicalize } from "@/lib/crypto/canonical";
import { fromB64u, toB64u, utf8 } from "@/lib/crypto/encoding";
import { buildSlip } from "@/lib/slips/issue";
import { buildLegacySlip } from "@/lib/slips/legacy";
import { buildIncomeClaims, fyMonths } from "@/lib/slips/income";
import { buildPresentation } from "@/lib/presentation/build";
import { createSessionStore } from "@/lib/presentation/session-store";
import { handleCreateSession, handleGetRequest, handlePollSession, handlePresent, type CreatedSession } from "@/lib/presentation/session-handler";
import { b64uDecodedBytes, formatBytes, jsonBytes, qrMultiple, slipSizes, utf8Length } from "@/lib/presentation/size";
import { flipOneByte, TAMPER_KINDS, tamperTest } from "@/lib/slips/tamper";
import { countSetBits, describeTables, memoryDemoStore, resetDemo, type DemoResetStore, type MemoryDemoState } from "@/lib/demo/reset";
import { supabaseDemoStore } from "@/lib/demo/reset-store";
import { HYBRID_ALG, type HolderKeys, type PresentationRequest, type Slip } from "@/lib/types/slip";
import type { IssuerInfo } from "@/lib/slips/check";
import type { SupabaseClient } from "@supabase/supabase-js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const ISS = "did:web:issuer.qrypta.local";
const issuer = generateHybridKeys();
const issuerKeys = publicKeysToB64u(issuer.pk) as Required<HolderKeys>;
const holderPair = generateHybridKeys();
const holder = publicKeysToB64u(holderPair.pk) as Required<HolderKeys>;

// ---------- demo reset: memory store ----------

function seeded(bytes = 16_384): MemoryDemoState {
  const bits = new Uint8Array(bytes);
  bits[0] = 0xff;
  bits[bytes - 1] = 0x01;
  return {
    fraudAlerts: [
      { id: 1, eventId: 1 },
      { id: 2, eventId: 2 },
      { id: 3, eventId: null },
    ],
    verificationEvents: [{ id: 1 }, { id: 2 }],
    reissueNonces: ["a", "b", "c"],
    slips: [
      { id: "s1", supersededBy: "s2" },
      { id: "s2", supersededBy: "s3" },
      { id: "s3", supersededBy: "s4" },
      { id: "s4", supersededBy: "s5" },
      { id: "s5", supersededBy: null },
    ],
    statusLists: new Map([["1", { bits, nextIndex: 42 }]]),
  };
}

const STEPS = ["deleteFraudAlerts", "deleteVerificationEvents", "deleteReissueNonces", "clearSupersededLinks", "deleteSlips"] as const;

describe("demo reset: failures and edge cases", () => {
  for (const step of STEPS) {
    it(`a failure at ${step} rejects and leaves the status list bits and next_index untouched`, async () => {
      const store = memoryDemoStore(seeded());
      const before = [...store.state.statusLists.get("1")!.bits];
      let listResetCalled = false;
      const orig = store.resetStatusList;
      store.resetStatusList = async (...a) => {
        listResetCalled = true;
        return orig(...a);
      };
      (store as unknown as Record<string, () => Promise<number>>)[step] = async () => {
        throw new Error(`boom at ${step}`);
      };
      await expect(resetDemo(store, { apply: true })).rejects.toThrow(`boom at ${step}`);
      expect(listResetCalled).toBe(false);
      const list = store.state.statusLists.get("1")!;
      expect([...list.bits]).toEqual(before);
      expect(list.nextIndex).toBe(42);
    });
  }

  it("a failure of the first read changes nothing at all", async () => {
    const state = seeded();
    const store = memoryDemoStore(state);
    const calls: string[] = [];
    for (const k of [...STEPS, "resetStatusList"] as const) {
      const f = store[k] as (...a: unknown[]) => Promise<unknown>;
      (store as unknown as Record<string, unknown>)[k] = async (...a: unknown[]) => (calls.push(k), f(...a));
    }
    store.read = async () => {
      throw new Error("read failed");
    };
    await expect(resetDemo(store, { apply: true })).rejects.toThrow("read failed");
    expect(calls).toEqual([]);
    expect(state.slips).toHaveLength(5);
  });

  it("the status list vanishing between read and reset rejects (tables already gone, nothing silently claimed)", async () => {
    const store = memoryDemoStore(seeded());
    const origRead = store.read;
    let first = true;
    store.read = async (id) => {
      const r = await origRead(id);
      if (first) {
        first = false;
        store.state.statusLists.delete("1");
      }
      return r;
    };
    await expect(resetDemo(store, { apply: true })).rejects.toThrow(/not found/);
  });

  it("a superseded chain of 5 (s1→s2→s3→s4→s5) is cleared and deleted", async () => {
    const store = memoryDemoStore(seeded());
    await expect(store.deleteSlips()).rejects.toThrow(/superseded_by/);
    const r = await resetDemo(store, { apply: true });
    expect(r.before.supersededLinks).toBe(4);
    expect(r.deleted).toMatchObject({ slips: 5, supersededLinks: 4 });
    expect(r.after).toMatchObject({ slips: 0, supersededLinks: 0 });
  });

  it("a self-referencing / cyclic superseded_by set is still deletable after clearing links", async () => {
    const state = seeded();
    state.slips = [
      { id: "a", supersededBy: "b" },
      { id: "b", supersededBy: "a" },
      { id: "c", supersededBy: "c" },
    ];
    const r = await resetDemo(memoryDemoStore(state), { apply: true });
    expect(r.deleted).toMatchObject({ slips: 3, supersededLinks: 3 });
    expect(state.slips).toEqual([]);
  });

  it("empty tables: apply deletes nothing and still clears the list", async () => {
    const bits = new Uint8Array(4);
    bits[2] = 0x10;
    const state: MemoryDemoState = { fraudAlerts: [], verificationEvents: [], reissueNonces: [], slips: [], statusLists: new Map([["1", { bits, nextIndex: 7 }]]) };
    const r = await resetDemo(memoryDemoStore(state), { apply: true });
    expect(r.deleted).toEqual({ fraudAlerts: 0, verificationEvents: 0, reissueNonces: 0, slips: 0, supersededLinks: 0 });
    expect(r.after?.statusList).toEqual({ id: "1", bytes: 4, nextIndex: 0, setBits: 0 });
  });

  it("everything empty and no list row: apply succeeds and reports nothing", async () => {
    const state: MemoryDemoState = { fraudAlerts: [], verificationEvents: [], reissueNonces: [], slips: [], statusLists: new Map() };
    const r = await resetDemo(memoryDemoStore(state), { apply: true });
    expect(r.before.statusList).toBeNull();
    expect(r.after).toEqual(r.before);
    expect(state.statusLists.size).toBe(0);
  });

  it("odd lengths: a 1-byte and a 3-byte list keep their length; bits counted exactly", async () => {
    for (const len of [1, 3, 17]) {
      const bits = new Uint8Array(len).fill(0xff);
      const state = seeded();
      state.statusLists = new Map([["1", { bits, nextIndex: len * 8 }]]);
      const r = await resetDemo(memoryDemoStore(state), { apply: true });
      expect(r.before.statusList).toEqual({ id: "1", bytes: len, nextIndex: len * 8, setBits: len * 8 });
      expect(r.after?.statusList).toEqual({ id: "1", bytes: len, nextIndex: 0, setBits: 0 });
      expect(state.statusLists.get("1")!.bits.length).toBe(len);
    }
  });

  it("a zero-length list row is reset to zero length", async () => {
    const state = seeded();
    state.statusLists = new Map([["1", { bits: new Uint8Array(0), nextIndex: 0 }]]);
    const r = await resetDemo(memoryDemoStore(state), { apply: true });
    expect(r.after?.statusList).toEqual({ id: "1", bytes: 0, nextIndex: 0, setBits: 0 });
  });

  it("another listId touches only that list", async () => {
    const state = seeded();
    const list1 = state.statusLists.get("1")!;
    state.statusLists.set("2", { bits: new Uint8Array([0xf0]), nextIndex: 4 });
    await resetDemo(memoryDemoStore(state), { apply: true, listId: "2" });
    expect(state.statusLists.get("2")).toEqual({ bits: new Uint8Array(1), nextIndex: 0 });
    expect(state.statusLists.get("1")).toBe(list1);
    expect(countSetBits(list1.bits)).toBe(9);
  });

  it("countSetBits: every single-bit byte and all 256 values", () => {
    for (let i = 0; i < 8; i++) expect(countSetBits(new Uint8Array([1 << i]))).toBe(1);
    const all = new Uint8Array(256).map((_, i) => i);
    expect(countSetBits(all)).toBe(1024);
    expect(countSetBits(new Uint8Array(0))).toBe(0);
  });

  it("describeTables: singular bit, superseded counts", () => {
    const lines = describeTables({ fraudAlerts: 0, verificationEvents: 0, reissueNonces: 0, slips: 2, supersededLinks: 1, statusList: { id: "1", bytes: 1, nextIndex: 1, setBits: 1 } });
    expect(lines.join("\n")).toContain("1 revoked bit, 8 bits long");
    expect(lines.join("\n")).toContain("2 (1 with superseded_by)");
  });

  it("dry run never calls a write method", async () => {
    const calls: string[] = [];
    const store = memoryDemoStore(seeded());
    const traced = Object.fromEntries(
      Object.entries(store).map(([k, v]) => [k, typeof v === "function" ? async (...a: unknown[]) => (calls.push(k), (v as (...x: unknown[]) => unknown)(...a)) : v]),
    ) as unknown as DemoResetStore;
    await resetDemo(traced, { apply: false });
    expect(calls).toEqual(["read"]);
  });
});

// ---------- demo reset: Supabase store against a fake client ----------

type Op = { table: string; method: string; args: unknown[] }[];

/** Minimal chainable fake of the supabase-js query builder: records calls, resolves via `answer`. */
function fakeDb(answer: (ops: Op) => { data?: unknown; count?: number | null; error?: { message: string } | null }) {
  const log: Op[] = [];
  const db = {
    from(table: string) {
      const ops: Op = [];
      log.push(ops);
      const builder: Record<string, unknown> = {};
      for (const m of ["select", "delete", "update", "not", "eq", "maybeSingle"]) {
        builder[m] = (...args: unknown[]) => {
          ops.push({ table, method: m, args });
          return builder;
        };
      }
      builder.then = (res: (v: unknown) => unknown, rej: (e: unknown) => unknown) => {
        try {
          const a = answer(ops);
          return Promise.resolve({ data: a.data ?? null, count: a.count ?? null, error: a.error ?? null }).then(res, rej);
        } catch (e) {
          return Promise.reject(e).then(res, rej);
        }
      };
      return builder;
    },
  };
  return { db: db as unknown as SupabaseClient, log };
}

describe("supabaseDemoStore (fake client)", () => {
  it("parses bytea hex (upper and lower case) and counts bits", async () => {
    const { db } = fakeDb((ops) => {
      if (ops[0].table === "status_lists") return { data: { bits: "\\x0F0aFF", next_index: 9 } };
      return { count: 2 };
    });
    const t = await supabaseDemoStore(db).read("1");
    expect(t.statusList).toEqual({ id: "1", bytes: 3, nextIndex: 9, setBits: 4 + 2 + 8 });
    expect(t.slips).toBe(2);
  });

  for (const bad of ["\\x0", "0f0f", "\\xzz", 42, null, "\\x0g"]) {
    it(`refuses a malformed bits value ${JSON.stringify(bad)}`, async () => {
      const { db } = fakeDb((ops) => (ops[0].table === "status_lists" ? { data: { bits: bad, next_index: 0 } } : { count: 0 }));
      await expect(supabaseDemoStore(db).read("1")).rejects.toThrow(/bytea/);
    });
  }

  it("a missing list row is null (not an error)", async () => {
    const { db } = fakeDb((ops) => (ops[0].table === "status_lists" ? { data: null } : { count: 0 }));
    expect((await supabaseDemoStore(db).read("1")).statusList).toBeNull();
  });

  it("count errors and delete errors are thrown, not reported as 0", async () => {
    const { db } = fakeDb(() => ({ error: { message: "permission denied" } }));
    const s = supabaseDemoStore(db);
    await expect(s.read("1")).rejects.toThrow(/permission denied/);
    await expect(s.deleteSlips()).rejects.toThrow(/delete slips failed/);
    await expect(s.clearSupersededLinks()).rejects.toThrow(/superseded_by/);
    await expect(s.resetStatusList("1", 4)).rejects.toThrow(/status list reset failed/);
  });

  it("deletes are filtered (`not is null`) so PostgREST accepts them; reset writes all-zero bytea and next_index 0", async () => {
    const { db, log } = fakeDb((ops) => (ops.some((o) => o.method === "update") && ops[0].table === "status_lists" ? { data: [{ id: "1" }] } : { count: 3 }));
    const s = supabaseDemoStore(db);
    expect(await s.deleteFraudAlerts()).toBe(3);
    expect(await s.deleteReissueNonces()).toBe(3);
    await s.resetStatusList("1", 3);
    const del = log[0];
    expect(del.map((o) => o.method)).toEqual(["delete", "not"]);
    expect(del[1].args).toEqual(["id", "is", null]);
    expect(log[1][1].args).toEqual(["nonce", "is", null]);
    const upd = log[2].find((o) => o.method === "update")!;
    expect((upd.args[0] as { bits: string; next_index: number }).bits).toBe("\\x000000");
    expect((upd.args[0] as { next_index: number }).next_index).toBe(0);
    expect(log[2].find((o) => o.method === "eq")!.args).toEqual(["id", "1"]);
  });

  it("resetStatusList throws when no row matched", async () => {
    const { db } = fakeDb(() => ({ data: [] }));
    await expect(supabaseDemoStore(db).resetStatusList("1", 1)).rejects.toThrow(/not found/);
  });
});

// ---------- demo-reset CLI against a fake PostgREST ----------

interface Req {
  method: string;
  path: string;
  body: string;
}

function startFakePostgrest(): Promise<{ server: Server; url: string; reqs: Req[] }> {
  const reqs: Req[] = [];
  const server = createServer((req: IncomingMessage, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const path = decodeURIComponent(req.url ?? "");
      reqs.push({ method: req.method ?? "", path, body });
      const headers: Record<string, string> = { "Content-Type": "application/json", "Content-Range": "*/2" };
      if (path.startsWith("/rest/v1/status_lists")) {
        if (req.method === "PATCH") {
          res.writeHead(200, headers).end(JSON.stringify([{ id: "1" }]));
          return;
        }
        const row = { bits: "\\x8001", next_index: 5 };
        const obj = String(req.headers.accept ?? "").includes("vnd.pgrst.object");
        res.writeHead(200, headers).end(JSON.stringify(obj ? row : [row]));
        return;
      }
      if (req.method === "HEAD") {
        res.writeHead(200, headers).end();
        return;
      }
      res.writeHead(200, headers).end("[]");
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, reqs })),
  );
}

function runCli(args: string[], env: Record<string, string | undefined>): Promise<{ code: number | null; out: string }> {
  const fullEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...process.env, ...env })) if (v !== undefined) fullEnv[k] = v;
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [`${ROOT}node_modules/tsx/dist/cli.mjs`, "scripts/demo-reset.ts", ...args], { cwd: ROOT, env: fullEnv as NodeJS.ProcessEnv });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("close", (code) => resolve({ code, out }));
  });
}

describe("demo-reset CLI", () => {
  let fake: Awaited<ReturnType<typeof startFakePostgrest>>;
  let env: Record<string, string | undefined>;
  beforeAll(async () => {
    fake = await startFakePostgrest();
    env = { NEXT_PUBLIC_SUPABASE_URL: fake.url, SUPABASE_SERVICE_ROLE_KEY: "test-key-not-real" };
  });
  afterAll(() => new Promise<void>((r) => fake.server.close(() => r())));

  it("refuses an unknown flag with exit 1 and makes no request", async () => {
    fake.reqs.length = 0;
    for (const flag of ["--force", "-y", "--yes=1", "--YES"]) {
      const r = await runCli([flag], env);
      expect(r.code, flag).toBe(1);
      expect(r.out).toMatch(/Unknown option/);
    }
    expect(fake.reqs).toEqual([]);
  }, 60_000);

  it("refuses non-http(s) base URLs with exit 1 and makes no request", async () => {
    fake.reqs.length = 0;
    for (const u of ["ftp://x.example", "notaurl", "javascript:alert(1)", "file:///etc/passwd"]) {
      const r = await runCli([u, "--yes"], env);
      expect(r.code, u).toBe(1);
      expect(r.out).toMatch(/Not an http\(s\) URL/);
    }
    expect(fake.reqs).toEqual([]);
  }, 60_000);

  it("refuses to run without Supabase env (exit 1)", async () => {
    const r = await runCli(["--yes"], { NEXT_PUBLIC_SUPABASE_URL: "", SUPABASE_SERVICE_ROLE_KEY: "" });
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/must be set/);
  }, 30_000);

  it("without --yes only reads (GET/HEAD), prints the dry run and the wallet link for the given host", async () => {
    fake.reqs.length = 0;
    const r = await runCli(["https://demo-words.trycloudflare.com"], env);
    expect(r.code).toBe(0);
    expect(r.out).toContain("Dry run (nothing changed)");
    expect(r.out).toContain("https://demo-words.trycloudflare.com/wallet?reset=demo");
    expect(r.out).toContain("next_index 5, 2 revoked bits, 16 bits long");
    expect(fake.reqs.length).toBeGreaterThan(0);
    expect(fake.reqs.every((q) => q.method === "GET" || q.method === "HEAD")).toBe(true);
  }, 30_000);

  it("with --yes writes in foreign-key-safe order and zeroes the list", async () => {
    fake.reqs.length = 0;
    const r = await runCli(["--yes"], env);
    expect(r.code).toBe(0);
    const writes = fake.reqs.filter((q) => q.method !== "GET" && q.method !== "HEAD").map((q) => `${q.method} ${q.path.split("?")[0]}`);
    expect(writes).toEqual([
      "DELETE /rest/v1/fraud_alerts",
      "DELETE /rest/v1/verification_events",
      "DELETE /rest/v1/reissue_nonces",
      "PATCH /rest/v1/slips",
      "DELETE /rest/v1/slips",
      "PATCH /rest/v1/status_lists",
    ]);
    const patch = fake.reqs.find((q) => q.method === "PATCH" && q.path.startsWith("/rest/v1/status_lists"))!;
    expect(JSON.parse(patch.body)).toMatchObject({ bits: "\\x0000", next_index: 0 });
    for (const q of fake.reqs.filter((x) => x.method === "DELETE")) expect(q.path).toMatch(/=not\.is\.null/);
  }, 30_000);
});

// ---------- size maths ----------

describe("size maths edge cases", () => {
  it("UTF-8: 1/2/3/4-byte characters and lone surrogates", () => {
    expect(utf8Length("")).toBe(0);
    expect(utf8Length("é")).toBe(2);
    expect(utf8Length("₹")).toBe(3);
    expect(utf8Length("😀")).toBe(4);
    expect("😀".length).toBe(2);
    expect(utf8Length("\ud800")).toBe(3); // replacement character, as fetch would send it
    expect(utf8Length("बैंक")).toBe(12);
  });

  it("jsonBytes: escapes, undefined, empty", () => {
    expect(jsonBytes(undefined)).toBe(0);
    expect(jsonBytes(() => 1)).toBe(0);
    expect(jsonBytes("")).toBe(2);
    expect(jsonBytes({})).toBe(2);
    expect(jsonBytes('"')).toBe(4); // "\""
    expect(jsonBytes("₹😀")).toBe(2 + 3 + 4);
    expect(jsonBytes("\u0001")).toBe(8); // "\u0001"
  });

  it("b64uDecodedBytes matches the real decoded length for every unpadded length", () => {
    for (let n = 0; n <= 70; n++) {
      const s = toB64u(new Uint8Array(n).fill(0xab));
      expect(b64uDecodedBytes(s), `n=${n}`).toBe(n);
      expect(fromB64u(s).length).toBe(n);
    }
  });

  it("b64uDecodedBytes does not throw on invalid input (display only)", () => {
    expect(() => b64uDecodedBytes("!!!!")).not.toThrow();
    expect(b64uDecodedBytes("A")).toBe(0);
    expect(b64uDecodedBytes("😀")).toBeGreaterThanOrEqual(0);
  });

  it("formatBytes and qrMultiple boundaries", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(9_999)).toBe("9,999 B");
    expect(formatBytes(10_000)).toBe("10.0 KB");
    expect(formatBytes(19_842)).toBe("19.8 KB");
    expect(qrMultiple(0)).toBe(0);
    expect(qrMultiple(1)).toBe(0);
    expect(qrMultiple(19_842)).toBe(6.7);
  });

  it("slipSizes measures UTF-8 for a non-ASCII issuer id (bytes > chars)", () => {
    const iss = "did:web:बैंक.example";
    const slip = buildSlip({ iss, holder, type: "AgeOver18", claims: { ageOver18: true, note: "₹" }, iat: 1_765_000_000, exp: 1_996_536_000, status: { list: "1", index: 0 }, sk: issuer.sk });
    const s = slipSizes(slip);
    const canon = canonicalize(slip.body);
    expect(s.body).toBe(utf8(canon).length);
    expect(s.body).toBeGreaterThan(canon.length);
    expect(s.slip).toBe(utf8(JSON.stringify(slip)).length);
    expect(s.slip).toBeGreaterThan(JSON.stringify(slip).length);
  });

  it("slipSizes on a slip with an empty seal half reports 0, not NaN", () => {
    const slip = buildSlip({ iss: ISS, holder, type: "AgeOver18", claims: { ageOver18: true }, iat: 1_765_000_000, exp: 1_996_536_000, status: { list: "1", index: 0 }, sk: issuer.sk });
    const s = slipSizes({ ...slip, seal: { ed25519: "" } });
    expect(s.sealEd25519).toBe(0);
    expect(s.sealMldsa65).toBe(0);
  });
});

// ---------- tamper demo on legacy and income slips ----------

describe("tamper demo: legacy and income slips", () => {
  const legacy = buildLegacySlip({
    iss: ISS,
    holderEd25519: holder.ed25519,
    type: "AgeOver18",
    claims: { ageOver18: true },
    iat: 1_740_000_000,
    exp: 1_771_536_000,
    status: { list: "1", index: 3 },
    edSk: issuer.sk.ed25519,
  });

  it("a legacy one-seal slip is rejected untampered and under every tamper", () => {
    expect(hybridVerify(utf8(canonicalize(legacy.body)), legacy.seal, issuerKeys)).toBe(false);
    const r = Object.fromEntries(TAMPER_KINDS.map((k) => [k, tamperTest(legacy, issuerKeys, k)]));
    for (const k of TAMPER_KINDS) expect(r[k].accepted).toBe(false);
    expect(r.flip_body_byte.seals).toEqual({ ed25519: false, mldsa65: false });
    expect(r.drop_mldsa65.seals).toEqual({ ed25519: true, mldsa65: false });
    expect(r.drop_ed25519.seals).toEqual({ ed25519: false, mldsa65: false });
  });

  const fy = "2026-27";
  const months = fyMonths(fy).slice(0, 7).map((month, i) => ({ month, amount: 18_000 + i * 1_234 }));
  const income = buildSlip({
    iss: ISS,
    holder,
    type: "IncomeRecordFY",
    claims: buildIncomeClaims({ fy, coversThrough: months[months.length - 1].month, account: "XXXX4821", months }),
    iat: 1_765_000_000,
    exp: 1_996_536_000,
    status: { list: "1", index: 11 },
    sk: issuer.sk,
  });

  it("an income slip verifies untampered and every tamper is rejected", () => {
    expect(hybridVerify(utf8(canonicalize(income.body)), income.seal, issuerKeys)).toBe(true);
    const r = Object.fromEntries(TAMPER_KINDS.map((k) => [k, tamperTest(income, issuerKeys, k)]));
    for (const k of TAMPER_KINDS) expect(r[k].accepted).toBe(false);
    expect(r.flip_body_byte.seals).toEqual({ ed25519: false, mldsa65: false });
    expect(r.drop_mldsa65.seals).toEqual({ ed25519: true, mldsa65: false });
    expect(r.drop_ed25519.seals).toEqual({ ed25519: false, mldsa65: true });
    expect(r.flip_body_byte.change).toMatch(/^byte \d+ of \d+ in the signed body/);
  });

  it("against the wrong issuer keys every tamper reports both seals failing", () => {
    const other = publicKeysToB64u(generateHybridKeys().pk) as Required<HolderKeys>;
    for (const k of TAMPER_KINDS) {
      const r = tamperTest(income, other, k);
      expect(r.accepted).toBe(false);
      expect(r.seals).toEqual({ ed25519: false, mldsa65: false });
    }
  });

  it("flipOneByte: quote/backslash avoidance, tiny inputs, input not mutated", () => {
    expect(() => flipOneByte(new Uint8Array(0))).toThrow();
    for (let b = 0; b < 256; b++) {
      const input = new Uint8Array([b]);
      const f = flipOneByte(input);
      expect(input[0]).toBe(b);
      expect(f.to).not.toBe(b);
      expect(f.to).not.toBe(0x22);
      expect(f.to).not.toBe(0x5c);
      expect(f.index).toBe(0);
    }
    const two = flipOneByte(new Uint8Array([0x41, 0x42]));
    expect(two.index).toBe(1);
  });
});

// ---------- presentationBytes ----------

describe("presentationBytes", () => {
  const info: IssuerInfo = { issuer: ISS, alg: HYBRID_ALG, keys: issuerKeys };
  const slipOf = (type: "AgeOver18" | "DrivingLicenceValid", claims: Record<string, unknown>, index: number): Slip =>
    buildSlip({ iss: ISS, holder, type, claims, iat: 1_765_000_000, exp: 1_996_536_000, status: { list: "1", index }, sk: issuer.sk });
  const required = [
    { type: "AgeOver18" as const, claims: ["ageOver18"] },
    { type: "DrivingLicenceValid" as const, claims: ["licenceValid"] },
  ];

  async function setup(deps: Parameters<typeof handlePresent>[2]) {
    const created = handleCreateSession(JSON.stringify({ verifierId: "swiftdrop-delivery", required }), deps).body as CreatedSession;
    const req = handleGetRequest(created.sessionId, deps).body as PresentationRequest;
    const age = slipOf("AgeOver18", { ageOver18: true, dobYear: 1998 }, 1);
    const dl = slipOf("DrivingLicenceValid", { licenceValid: true, licenceClass: "LMV" }, 2);
    const p = await buildPresentation(
      req,
      [
        { slip: age, disclosures: [age.disclosures[0]] },
        { slip: dl, disclosures: [dl.disclosures[0]] },
      ],
      { publicKeys: holder, sign: async (m: Uint8Array) => hybridSign(m, holderPair.sk) },
    );
    return { created, p };
  }

  it("counts UTF-8 bytes of a multi-byte body (bad echo → still recorded), wallet response stays {result, detail}", async () => {
    const store = createSessionStore();
    const deps = { store, issuer: () => info };
    const { created, p } = await setup(deps);
    const body = JSON.stringify({ ...p, verifierId: "swiftdrop-délivery-₹😀" });
    expect(utf8Length(body)).toBeGreaterThan(body.length);
    const r = await handlePresent(created.sessionId, body, deps);
    expect(r.status).toBe(200);
    expect(Object.keys(r.body as object).sort()).toEqual(["detail", "result"]);
    expect((r.body as { result: string }).result).toBe("bad_holder_proof");
    expect(JSON.stringify(r.body)).not.toMatch(/presentationBytes|\d{4,}/);
    const polled = handlePollSession(created.sessionId, created.pollToken, deps).body as { outcome: { presentationBytes?: number } };
    expect(polled.outcome.presentationBytes).toBe(utf8Length(body));
    expect(polled.outcome.presentationBytes).not.toBe(body.length);
  });

  it("extra whitespace in the body is counted (bytes as received, not re-serialised)", async () => {
    const store = createSessionStore();
    const deps = { store, issuer: () => info };
    const { created, p } = await setup(deps);
    const body = JSON.stringify(p, null, 2);
    const r = await handlePresent(created.sessionId, body, deps);
    expect((r.body as { result: string }).result).toBe("valid");
    const polled = handlePollSession(created.sessionId, created.pollToken, deps).body as { outcome: { presentationBytes?: number } };
    expect(polled.outcome.presentationBytes).toBe(utf8Length(body));
    expect(polled.outcome.presentationBytes).toBeGreaterThan(utf8Length(JSON.stringify(p)));
  });

  it("with a fraud recorder and with a verifier crash, the wallet still gets only {result, detail}", async () => {
    // fraud recorder present
    {
      const store = createSessionStore();
      const deps = { store, issuer: () => info, fraud: async () => ({ status: "unavailable" as const }) };
      const { created, p } = await setup(deps);
      const body = JSON.stringify(p);
      const r = await handlePresent(created.sessionId, body, deps);
      expect(Object.keys(r.body as object).sort()).toEqual(["detail", "result"]);
      const polled = handlePollSession(created.sessionId, created.pollToken, deps).body as { outcome: { presentationBytes?: number; fraud?: unknown } };
      expect(polled.outcome.presentationBytes).toBe(utf8Length(body));
      expect(polled.outcome.fraud).toEqual({ status: "unavailable" });
    }
    // status hook throws -> fails closed, size still recorded
    {
      const store = createSessionStore();
      const deps = {
        store,
        issuer: () => info,
        isRevoked: async () => {
          throw new Error("status down");
        },
      };
      const { created, p } = await setup(deps);
      const body = JSON.stringify(p);
      const r = await handlePresent(created.sessionId, body, deps);
      expect(Object.keys(r.body as object).sort()).toEqual(["detail", "result"]);
      const polled = handlePollSession(created.sessionId, created.pollToken, deps).body as { outcome: { presentationBytes?: number } };
      expect(polled.outcome.presentationBytes).toBe(utf8Length(body));
    }
  });

  it("refused bodies (400 malformed, 409 replay) carry only an error and record nothing new", async () => {
    const store = createSessionStore();
    const deps = { store, issuer: () => info };
    const { created, p } = await setup(deps);
    const bad = await handlePresent(created.sessionId, "{not json", deps);
    expect(bad.status).toBe(400);
    expect(Object.keys(bad.body as object)).toEqual(["error"]);
    // session not used by the malformed body
    const body = JSON.stringify(p);
    const ok = await handlePresent(created.sessionId, body, deps);
    expect(ok.status).toBe(200);
    const replay = await handlePresent(created.sessionId, JSON.stringify(p, null, 4), deps);
    expect(replay.status).toBe(409);
    expect(Object.keys(replay.body as object)).toEqual(["error"]);
    const polled = handlePollSession(created.sessionId, created.pollToken, deps).body as { outcome: { presentationBytes?: number } };
    expect(polled.outcome.presentationBytes).toBe(utf8Length(body));
  });

  it("the request read by the wallet (GET /v/) never carries presentationBytes", async () => {
    const store = createSessionStore();
    const deps = { store, issuer: () => info };
    const { created, p } = await setup(deps);
    await handlePresent(created.sessionId, JSON.stringify(p), deps);
    const again = handleGetRequest(created.sessionId, deps);
    expect(JSON.stringify(again.body)).not.toContain("presentationBytes");
  });
});
