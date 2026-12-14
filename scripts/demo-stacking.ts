// Demo step 0 (§7.8): "watch a stolen identity get caught". One IdentityVerified slip is
// presented at 15 mock lending apps within a minute, through the real flow: bank login,
// /api/issue, then for each lender a verifier session, the wallet's request read, a hybrid
// holder proof and POST /v/{id}. The fraud log scores every presentation; the 15th distinct
// lender in the hour raises a critical "Loan stacking" alert on /operator.
//
// Usage: npm run demo:stacking [-- <base url>]   (default http://localhost:3000, or QRYPTA_URL)
// Needs the app running (npm run dev, or npm run build && npm start). The holder keys are
// throwaway Node-side keys, standing in for the thief's copy of a stolen wallet.
// Reads the operator's alert list with OPERATOR_TOKEN (from .env.local or the environment); it
// must equal the server's OPERATOR_TOKEN. Without it (401/503) the script reads the last
// lender's verdict instead, says the alert was raised and points at /operator (exit 0).
// Rate limits: 30 sessions and 30 presentations per 10 min per address, so run it at most
// twice in 10 minutes (restart the server to reset).
import { generateHybridKeys, hybridSign, publicKeysToB64u } from "@/lib/crypto/hybrid";
import { buildPresentation, matchRequest, pickDisclosures } from "@/lib/presentation/build";
import { getVerifier, MOCK_LENDER_COUNT } from "@/lib/presentation/verifiers";
import type { PresentationRequest, Slip } from "@/lib/types/slip";

const BASE = (process.argv[2] ?? process.env.QRYPTA_URL ?? "http://localhost:3000").replace(/\/+$/, "");

async function call<T>(path: string, init: RequestInit & { expect?: number[] } = {}): Promise<{ status: number; body: T; res: Response }> {
  const res = await fetch(`${BASE}${path}`, init);
  const text = await res.text();
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  if (!(init.expect ?? [200, 201]).includes(res.status)) {
    const msg = typeof body === "object" && body && "error" in body ? (body as { error: string }).error : text.slice(0, 200);
    throw new Error(`${init.method ?? "GET"} ${path}: HTTP ${res.status}: ${msg}`);
  }
  return { status: res.status, body: body as T, res };
}

const json = (body: unknown, headers: Record<string, string> = {}): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json", ...headers },
  body: JSON.stringify(body),
});

async function main() {
  console.log(`Qrypta loan-stacking demo against ${BASE}\n`);

  // 1. A slip to steal: bank login as the demo worker and get one IdentityVerified slip.
  const login = await call<unknown>("/api/bank/login", json({ username: "ravi", password: "pune-gig-2026" }));
  const cookie = login.res.headers.get("set-cookie")?.match(/qrypta_bank=[^;]+/)?.[0];
  if (!cookie) throw new Error("bank login returned no session cookie");
  const keys = generateHybridKeys();
  const holder = publicKeysToB64u(keys.pk) as Required<ReturnType<typeof publicKeysToB64u>>;
  const issued = await call<{ slips: Slip[] }>("/api/issue", json({ holder, types: ["IdentityVerified"] }, { Cookie: cookie }));
  await call("/api/bank/logout", { method: "POST", headers: { Cookie: cookie }, expect: [200, 204] }).catch(() => {});
  const slips = issued.body.slips;
  console.log(`Issued 1 IdentityVerified slip (id ${slips[0].id.slice(0, 10)}…). Presenting it at ${MOCK_LENDER_COUNT} lenders:\n`);

  const signer = { publicKeys: holder, sign: async (msg: Uint8Array) => hybridSign(msg, keys.sk) };
  const started = Date.now();
  let last: { sessionId: string; pollToken: string } | undefined;

  // 2. The same slip at 15 distinct lending apps, one after another.
  for (let i = 1; i <= MOCK_LENDER_COUNT; i++) {
    const verifier = getVerifier(`mocklender-${String(i).padStart(2, "0")}`)!;
    const session = await call<{ sessionId: string; pollToken: string; path: string }>("/api/sessions", json({ verifierId: verifier.id, required: verifier.request }));
    last = { sessionId: session.body.sessionId, pollToken: session.body.pollToken };
    const req = await call<PresentationRequest>(session.body.path, { headers: { Accept: "application/json" } });
    const [m] = matchRequest(req.body.required, slips, holder);
    if (!m.slip) throw new Error("the issued slip does not match the request");
    const p = await buildPresentation(req.body, [{ slip: m.slip, disclosures: pickDisclosures(m.slip, m.requested.claims) }], signer);
    const out = await call<{ result: string }>(session.body.path, json(p));
    console.log(`  ${String(i).padStart(2)}. ${verifier.name.padEnd(26)} ${out.body.result}`);
  }
  console.log(`\nDone in ${((Date.now() - started) / 1000).toFixed(1)} s.`);

  // 3. What the operator sees.
  const alerts = await call<{ alerts: { fingerprint: string; score: number; severity: string; createdAt: number; hits: { name: string; score: number; detail: string }[] }[] }>("/api/fraud/alerts", {
    headers: { Authorization: `Bearer ${process.env.OPERATOR_TOKEN ?? ""}` },
    expect: [200, 401, 503],
  });
  if (alerts.status !== 200) {
    // No (or a different) OPERATOR_TOKEN here: the alert list is closed to this script. The
    // last lender's own verdict still carries the fraud score (verifier poll), so use that.
    const poll = last
      ? await call<{ status: string; outcome?: { fraud?: { status: string; alert?: boolean; severity?: string; score?: number } } }>(`/api/sessions/${last.sessionId}`, {
          headers: { "X-Poll-Token": last.pollToken },
        }).catch(() => undefined)
      : undefined;
    const fraud = poll?.body.outcome?.fraud;
    if (fraud?.status === "ok" && !fraud.alert) {
      console.log("\nThe last lender saw no alert. Is the fraud log reachable (migration 003 applied, FRAUD_FINGERPRINT_KEY set)? Check the server log.");
      process.exitCode = 1;
      return;
    }
    if (fraud?.status === "unavailable") {
      console.log("\nThe fraud log was unavailable for the last lender. Check the server log (migration 003, FRAUD_FINGERPRINT_KEY).");
      process.exitCode = 1;
      return;
    }
    const what = fraud?.status === "ok" ? ` (${fraud.severity?.toUpperCase()}, score ${fraud.score})` : "";
    console.log(`\nAlert raised${what}; open ${BASE}/operator to see it (set OPERATOR_TOKEN in .env.local to print it here).`);
    return;
  }
  // Only an alert raised during this run (an older one would be from an earlier rehearsal).
  // Allow a little clock skew between this machine and the server.
  const a = alerts.body.alerts.find((x) => x.createdAt >= started - 5_000);
  if (!a) {
    console.log("\nNo alert from this run on the operator dashboard. Is the fraud log reachable (migration 003 applied, FRAUD_FINGERPRINT_KEY set)? Check the server log.");
    process.exitCode = 1;
    return;
  }
  console.log(`\nNewest alert on ${BASE}/operator: ${a.severity.toUpperCase()}, score ${a.score}, slip ${a.fingerprint}…`);
  for (const h of a.hits) console.log(`  ${h.name} +${h.score}: ${h.detail}`);
}

main().catch((e) => {
  console.error(`\n${e instanceof Error ? e.message : e}`);
  process.exitCode = 1;
});
