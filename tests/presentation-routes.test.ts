import { describe, it, expect, beforeAll } from "vitest";
import { NextRequest } from "next/server";
import { toB64u } from "@/lib/crypto/encoding";
import { issueSlips } from "@/lib/slips/issue";
import { getWorker } from "@/lib/issuer/mock-workers";
import { loadIssuerKeys } from "@/lib/issuer/keys";
import { buildPresentation, matchRequest, pickDisclosures } from "@/lib/presentation/build";
import type { CreatedSession } from "@/lib/presentation/session-handler";
import { DEMO_VERIFIERS } from "@/lib/presentation/verifiers";
import type { PresentationRequest } from "@/lib/types/slip";
import { memoryKV } from "@/lib/wallet/storage";
import { setupWallet } from "@/lib/wallet/vault";
import { memoryIssuerStore } from "@/lib/slips/registry";
import { configureIssuerBackend } from "@/lib/slips/server";

const seed = () => toB64u(crypto.getRandomValues(new Uint8Array(32)));

beforeAll(() => {
  // No Supabase in tests: the status list comes from an in-memory issuer store.
  configureIssuerBackend((() => { const m = memoryIssuerStore(); return { store: m, registry: m, statusSource: m }; })());
  // Issuer keys for this test process (routes read them via issuerPublicInfo()).
  process.env.ISSUER_ID = "did:web:issuer.qrypta.test";
  process.env.ISSUER_ED25519_SK = seed();
  process.env.ISSUER_MLDSA65_SK = seed();
});

let ip = 0;
const json = (url: string, body: unknown, headers: Record<string, string> = {}) =>
  new NextRequest(url, {
    method: "POST",
    headers: { "content-type": "application/json", "x-forwarded-for": `10.1.0.${++ip}`, ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
const params = (sessionId: string) => ({ params: Promise.resolve({ sessionId }) });
const delivery = DEMO_VERIFIERS[0];

async function createSession(): Promise<CreatedSession> {
  const { POST } = await import("@/app/api/sessions/route");
  const res = await POST(json("http://localhost/api/sessions", { verifierId: delivery.id, required: delivery.request }));
  expect(res.status).toBe(201);
  expect(res.headers.get("cache-control")).toBe("no-store");
  return res.json();
}

describe("presentation routes", () => {
  it("full flow over the route handlers: create, read, present, poll", async () => {
    const s = await createSession();
    const v = await import("@/app/v/[sessionId]/route");
    const poll = await import("@/app/api/sessions/[sessionId]/route");

    const getRes = await v.GET(new NextRequest(`http://localhost/v/${s.sessionId}`, { headers: { accept: "application/json" } }), params(s.sessionId));
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("cache-control")).toBe("no-store");
    const req = (await getRes.json()) as PresentationRequest;

    // Wallet with slips sealed by the env issuer keys.
    const w = await setupWallet(memoryKV(), "246810", { iterations: 1_000 });
    const issuer = loadIssuerKeys(process.env);
    const claims = getWorker("ravi")!.claims;
    let n = 0;
    const slips = await issueSlips(
      { holder: w.holder.publicKeys, slips: (["AgeOver18", "DrivingLicenceValid"] as const).map((type) => ({ type, claims: claims[type], ttlSeconds: 3600 })) },
      { store: { allocateStatusIndexes: async (k) => Array.from({ length: k }, () => ({ list: "1", index: n++ })), insertSlips: async () => {} }, issuer: { id: issuer.id, sk: issuer.sk } },
    );
    const matches = matchRequest(req.required, slips, w.holder.publicKeys);
    const p = await buildPresentation(req, matches.map((m) => ({ slip: m.slip!, disclosures: pickDisclosures(m.slip!, m.requested.claims) })), w.holder);

    const postRes = await v.POST(json(`http://localhost/v/${s.sessionId}`, p), params(s.sessionId));
    expect(postRes.status).toBe(200);
    expect(await postRes.json()).toMatchObject({ result: "valid" });

    const replay = await v.POST(json(`http://localhost/v/${s.sessionId}`, p), params(s.sessionId));
    expect(replay.status).toBe(409);

    const noToken = await poll.GET(new NextRequest(`http://localhost/api/sessions/${s.sessionId}`), params(s.sessionId));
    expect(noToken.status).toBe(403);
    const polled = await poll.GET(new NextRequest(`http://localhost/api/sessions/${s.sessionId}`, { headers: { "x-poll-token": s.pollToken } }), params(s.sessionId));
    expect(polled.status).toBe(200);
    const body = await polled.json();
    expect(body.status).toBe("done");
    expect(body.outcome.claims).toEqual({ AgeOver18: { ageOver18: true }, DrivingLicenceValid: { licenceValid: true } });
  });

  it("a browser opening the QR link is sent to the wallet", async () => {
    const s = await createSession();
    const v = await import("@/app/v/[sessionId]/route");
    const res = await v.GET(new NextRequest(`http://localhost/v/${s.sessionId}`, { headers: { accept: "text/html,application/xhtml+xml,*/*;q=0.8" } }), params(s.sessionId));
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(`/wallet?request=${encodeURIComponent(`/v/${s.sessionId}`)}`);
  });

  it("POSTs must be JSON and capped", async () => {
    const { POST } = await import("@/app/api/sessions/route");
    expect((await POST(json("http://localhost/api/sessions", "{}", { "content-type": "text/plain" }))).status).toBe(415);
    expect((await POST(json("http://localhost/api/sessions", { pad: "x".repeat(5000) }))).status).toBe(413);
    const s = await createSession();
    const v = await import("@/app/v/[sessionId]/route");
    expect((await v.POST(json(`http://localhost/v/${s.sessionId}`, "{}", { "content-type": "application/x-www-form-urlencoded" }), params(s.sessionId))).status).toBe(415);
    expect((await v.POST(json(`http://localhost/v/${s.sessionId}`, { pad: "x".repeat(70_000) }), params(s.sessionId))).status).toBe(413);
  });

  it("session creation is rate limited per client address", async () => {
    const { POST } = await import("@/app/api/sessions/route");
    const mk = () => POST(json("http://localhost/api/sessions", { verifierId: delivery.id, required: delivery.request }, { "x-forwarded-for": "192.0.2.9" }));
    for (let i = 0; i < 30; i++) expect((await mk()).status).toBe(201);
    expect((await mk()).status).toBe(429);
  });
});
