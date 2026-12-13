// POST /api/issue logic, with its dependencies injected so it is testable without
// Supabase or env keys. The route file only wires real dependencies in.
import type { Slip } from "@/lib/types/slip";
import { coversThroughError, incomeSlipRequest, lastCompletedMonth, type WorkerIncome } from "./income";
import { issueSlips, type IssuerSigner, type SlipRequest, type SlipStore } from "./issue";
import { INCOME_TYPE, MAX_ISSUE_REQUEST_BYTES, parseIssueRequest, type IssuableType } from "./issue-request";
import type { SlipRegistry } from "./registry";

/** Validity of the phase 2 slip types (re-issued on renewal, revoked if superseded). */
export const SLIP_TTL_SECONDS: Record<IssuableType, number> = {
  AgeOver18: 365 * 24 * 3600,
  DrivingLicenceValid: 365 * 24 * 3600,
  IdentityVerified: 365 * 24 * 3600,
  BankAccountVerified: 365 * 24 * 3600,
};

/** Who is asking: the worker id from the verified bank login session (never the body). */
export interface IssueAuth {
  workerId: string;
}

export interface IssueDeps {
  store: SlipStore;
  issuer: () => IssuerSigner;
  /** Server-side KYC record lookup: claim values never come from the client. */
  workerClaims: (workerId: string) => Record<IssuableType, Record<string, unknown>> | undefined;
  /** The bank's own transaction data for the income slip. Omitted = income slips unavailable (404). */
  workerIncome?: (workerId: string) => WorkerIncome | undefined;
  /**
   * When given, issuing an income slip revokes and supersedes the worker's older live income
   * slips (one income slip per bank: only the latest verifies).
   */
  registry?: SlipRegistry;
  /** Called with each status list id that changed (drops the published list's cache). */
  onRevoked?: (listId: string) => void;
  now?: () => Date;
  /** Rate limit per worker: false = refuse with 429. Omitted = no limit (tests). */
  allowIssue?: (workerId: string) => boolean;
}

export type IssueResponse =
  | { status: 200; body: { slips: Slip[] } }
  | { status: 400 | 401 | 404 | 409 | 413 | 429 | 500; body: { error: string } };

export async function handleIssue(rawBody: string, deps: IssueDeps, auth: IssueAuth | null): Promise<IssueResponse> {
  if (!auth) return { status: 401, body: { error: "bank login required" } };
  if (new TextEncoder().encode(rawBody).length > MAX_ISSUE_REQUEST_BYTES) {
    return { status: 413, body: { error: "request body too large" } };
  }
  let json: unknown;
  try {
    json = JSON.parse(rawBody);
  } catch {
    return { status: 400, body: { error: "body must be JSON" } };
  }
  const parsed = parseIssueRequest(json);
  if (!parsed.ok) return { status: 400, body: { error: parsed.error } };
  const req = parsed.value;

  const claims = deps.workerClaims(auth.workerId);
  if (!claims) return { status: 404, body: { error: "unknown worker" } };
  const now = deps.now?.() ?? new Date();
  const wantsIncome = req.types.includes(INCOME_TYPE);
  let income: WorkerIncome | undefined;
  let coversThrough: string | undefined;
  if (wantsIncome) {
    income = deps.workerIncome?.(auth.workerId);
    if (!income) return { status: 404, body: { error: "the bank holds no income record for this worker" } };
    coversThrough = req.coversThrough ?? lastCompletedMonth(now);
    const rangeErr = coversThroughError(coversThrough, now);
    if (rangeErr) return { status: 400, body: { error: rangeErr } };
  }
  // Counted only for well-formed requests from a logged-in worker.
  if (deps.allowIssue && !deps.allowIssue(auth.workerId)) {
    return { status: 429, body: { error: "too many issue requests; try again later" } };
  }

  try {
    if (wantsIncome && deps.registry) {
      // Never hand out an older income slip while a live one covers a later month: the
      // newer issuance would supersede (revoke) the better record.
      const later = (await deps.registry.liveIncomeSlips(auth.workerId)).filter(
        (r) => r.coversThrough !== null && r.coversThrough > coversThrough! && Date.parse(r.expiresAt) > now.getTime(),
      );
      if (later.length) {
        return { status: 409, body: { error: `a live income slip already covers through ${later.map((r) => r.coversThrough).sort().at(-1)}` } };
      }
    }
    // All requested types in one allocation and one insert: all slips or none.
    const requests: SlipRequest[] = req.types.map((type) =>
      type === INCOME_TYPE ? incomeSlipRequest(income!, coversThrough!, now) : { type, claims: claims[type], ttlSeconds: SLIP_TTL_SECONDS[type] },
    );
    const slips: Slip[] = await issueSlips(
      { holder: req.holder, now, workerRef: auth.workerId, slips: requests },
      { store: deps.store, issuer: deps.issuer() },
    );
    const incomeSlip = slips.find((s) => s.body.type === INCOME_TYPE);
    if (incomeSlip && deps.registry) {
      // Only the newest income slip may verify: revoke older ones in one SQL call (row locks,
      // no cap). The new slips are already stored, so a failure here is logged, not returned:
      // the next income issuance or refresh supersedes the stragglers.
      try {
        for (const listId of await deps.registry.supersedeIncome(auth.workerId, incomeSlip.id)) deps.onRevoked?.(listId);
      } catch (e) {
        console.error("issue: superseding older income slips failed:", e instanceof Error ? e.message : e);
      }
    }
    return { status: 200, body: { slips } };
  } catch (e) {
    // Details go to the server log only; they may name env vars or database errors.
    console.error("issue failed:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "issuance failed" } };
  }
}
