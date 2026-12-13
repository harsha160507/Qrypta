// POST /api/income/refresh logic (§7.1a), dependencies injected so tests need no Supabase.
//
// The wallet sends the income slip it holds: { slip: {body, seal}, coversThrough: <its
// encoded coversThrough disclosure> }. The bank stores no claim values, so the disclosure
// is how it learns which month the slip covers; it trusts it only because the disclosure
// hashes into `_sd` of a body that carries the bank's own double seal.
//
// The bank then re-issues the slip through the last completed month (within the slip's FY:
// a finished year ends at March), bound to the same holder keys, with a new status index
// and `exp` = end of next month, and revokes the old slip with superseded_by = the new one.
// Bank session required, and the old slip must belong to the logged-in worker (404
// otherwise, no existence leak). An expired, revoked or superseded slip cannot be refreshed.
// If the old slip is revoked or refreshed concurrently, or revoking it fails, the new slip
// is withdrawn (revoked) so two income slips never verify at once.
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { hybridVerify } from "@/lib/crypto/hybrid";
import { parseSeal, parseSlipBody } from "@/lib/presentation/request";
import { verifyDisclosure } from "@/lib/sd/disclosure";
import { HYBRID_ALG, type Slip } from "@/lib/types/slip";
import { slipIdFromBody } from "./id";
import { fyMonths, fyOfMonth, incomeSlipRequest, isMonth, lastCompletedMonth, type WorkerIncome } from "./income";
import { issueSlips, type IssuerSigner, type SlipStore } from "./issue";
import { INCOME_TYPE } from "./issue-request";
import type { SlipRegistry } from "./registry";
import type { WorkerAuth } from "./revoke-handler";

/** Body ≈ 9 KB (ML-DSA key in `sub`, 3,309-byte seal, up to 29 `_sd` hashes). */
export const MAX_REFRESH_REQUEST_BYTES = 32 * 1024;

export interface RefreshDeps {
  store: SlipStore;
  registry: SlipRegistry;
  issuer: () => IssuerSigner & { publicKeys: { ed25519: string; mldsa65: string } };
  workerIncome: (workerId: string) => WorkerIncome | undefined;
  now?: () => Date;
  /** Rate limit per worker: false = 429. Omitted = no limit (tests). */
  allow?: (workerId: string) => boolean;
  onRevoked?: (listId: string) => void;
}

export type RefreshResponse =
  | { status: 200; body: { slip: Slip; supersedes: string } }
  | { status: 400 | 401 | 404 | 409 | 413 | 429 | 500; body: { error: string } };

const bad = (error: string): RefreshResponse => ({ status: 400, body: { error } });

export async function handleIncomeRefresh(rawBody: string, deps: RefreshDeps, auth: WorkerAuth | null): Promise<RefreshResponse> {
  if (!auth) return { status: 401, body: { error: "bank login required" } };
  if (new TextEncoder().encode(rawBody).length > MAX_REFRESH_REQUEST_BYTES) return { status: 413, body: { error: "request body too large" } };
  let json: unknown;
  try {
    json = JSON.parse(rawBody);
  } catch {
    return bad("body must be JSON");
  }
  if (typeof json !== "object" || json === null || Array.isArray(json)) return bad("body must be a JSON object");
  const extra = Object.keys(json).filter((k) => k !== "slip" && k !== "coversThrough");
  if (extra.length) return bad(`unknown field(s): ${extra.join(", ").slice(0, 80)}`);
  const input = json as { slip?: unknown; coversThrough?: unknown };
  if (typeof input.slip !== "object" || input.slip === null || Array.isArray(input.slip)) return bad("slip must be {body, seal}");
  const slipIn = input.slip as Record<string, unknown>;
  if (Object.keys(slipIn).some((k) => k !== "body" && k !== "seal")) return bad("slip must be {body, seal}");
  const body = parseSlipBody(slipIn.body);
  if (!body.ok) return bad(body.error);
  const seal = parseSeal(slipIn.seal, "seal");
  if (!seal.ok) return bad(seal.error);
  if (typeof input.coversThrough !== "string" || input.coversThrough.length > 512) return bad("coversThrough must be the slip's encoded disclosure");

  let issuer: ReturnType<RefreshDeps["issuer"]>;
  try {
    issuer = deps.issuer();
  } catch (e) {
    console.error("income refresh: issuer keys unavailable:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "refresh failed" } };
  }

  // Our own double seal on an income slip, else nothing in it can be trusted.
  const old = body.value;
  if (old.type !== INCOME_TYPE) return bad("only an IncomeRecordFY slip can be refreshed");
  if (old.iss !== issuer.id || old.alg !== HYBRID_ALG || !hybridVerify(utf8(canonicalize(old)), seal.value, issuer.publicKeys)) {
    return bad("not an income slip sealed by this bank");
  }
  if (!old.sub.mldsa65) return bad("slip holder key is not hybrid");
  const disclosed = verifyDisclosure(input.coversThrough, old._sd);
  if (!disclosed || disclosed[1] !== "coversThrough" || !isMonth(disclosed[2])) return bad("coversThrough disclosure does not match the slip");
  const oldCovers = disclosed[2];

  const oldId = slipIdFromBody(old); // recomputed, never sent
  if (deps.allow && !deps.allow(auth.workerId)) return { status: 429, body: { error: "too many refresh requests; try again later" } };

  try {
    const rec = await deps.registry.getSlip(oldId);
    if (!rec || rec.workerRef !== auth.workerId) return { status: 404, body: { error: "no such slip" } };
    if (rec.supersededBy) return { status: 409, body: { error: "this slip was already refreshed; use the newer one" } };
    if (rec.revokedAt) return { status: 409, body: { error: "this slip is revoked" } };
    if (rec.coversThrough !== null && rec.coversThrough !== oldCovers) return bad("coversThrough does not match the bank's record");

    const now = deps.now?.() ?? new Date();
    if (old.exp * 1000 <= now.getTime()) return { status: 409, body: { error: "this slip has expired; get a new income slip from the bank" } };
    const last = lastCompletedMonth(now);
    if (oldCovers >= last) return { status: 409, body: { error: `already covers the last completed month (${last})` } };
    const fy = fyOfMonth(oldCovers);
    const fyEnd = fyMonths(fy)[11];
    if (oldCovers === fyEnd) return { status: 409, body: { error: `FY ${fy} is complete; the new year starts with a new FY slip` } };
    // Straight to the last completed month, but never past the end of the slip's FY.
    const next = last < fyEnd ? last : fyEnd;
    const income = deps.workerIncome(auth.workerId);
    if (!income) return { status: 404, body: { error: "the bank holds no income record for this worker" } };

    const [slip] = await issueSlips(
      { holder: { ed25519: old.sub.ed25519, mldsa65: old.sub.mldsa65 }, now, workerRef: auth.workerId, slips: [incomeSlipRequest(income, next, now)] },
      { store: deps.store, issuer: { id: issuer.id, sk: issuer.sk } },
    );
    const withdraw = async () => {
      try {
        await deps.registry.revokeSlip(slip.id);
        deps.onRevoked?.(slip.body.status.list);
      } catch (e) {
        console.error("income refresh: withdrawing the new slip failed:", e instanceof Error ? e.message : e);
      }
    };
    let outcome;
    try {
      outcome = await deps.registry.revokeSlip(oldId, slip.id);
    } catch (e) {
      console.error("income refresh: revoking the old slip failed:", e instanceof Error ? e.message : e);
      await withdraw();
      return { status: 500, body: { error: "refresh failed" } };
    }
    if (outcome !== "revoked") {
      // Another refresh won, or the old slip was revoked meanwhile: withdraw ours.
      await withdraw();
      return {
        status: 409,
        body: { error: outcome === "already_revoked" ? "this slip is revoked" : "this slip was already refreshed; use the newer one" },
      };
    }
    deps.onRevoked?.(rec.status.list);
    return { status: 200, body: { slip, supersedes: oldId } };
  } catch (e) {
    console.error("income refresh failed:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "refresh failed" } };
  }
}
