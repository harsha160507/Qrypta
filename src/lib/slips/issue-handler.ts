// POST /api/issue logic, with its dependencies injected so it is testable without
// Supabase or env keys. The route file only wires real dependencies in.
import type { Slip } from "@/lib/types/slip";
import { issueSlips, type IssuerSigner, type SlipStore } from "./issue";
import { MAX_ISSUE_REQUEST_BYTES, parseIssueRequest, type IssuableType } from "./issue-request";

/** Validity of the phase 2 slip types (re-issued on renewal, revoked if superseded). */
export const SLIP_TTL_SECONDS: Record<IssuableType, number> = {
  AgeOver18: 365 * 24 * 3600,
  DrivingLicenceValid: 365 * 24 * 3600,
  IdentityVerified: 365 * 24 * 3600,
  BankAccountVerified: 365 * 24 * 3600,
};

export interface IssueDeps {
  store: SlipStore;
  issuer: () => IssuerSigner;
  /** Server-side KYC record lookup: claim values never come from the client. */
  workerClaims: (workerId: string) => Record<IssuableType, Record<string, unknown>> | undefined;
  now?: () => Date;
}

export type IssueResponse =
  | { status: 200; body: { slips: Slip[] } }
  | { status: 400 | 404 | 413 | 500; body: { error: string } };

export async function handleIssue(rawBody: string, deps: IssueDeps): Promise<IssueResponse> {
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

  const claims = deps.workerClaims(req.workerId);
  if (!claims) return { status: 404, body: { error: "unknown worker" } };

  try {
    // All requested types in one allocation and one insert: all slips or none.
    const slips: Slip[] = await issueSlips(
      {
        holder: req.holder,
        now: deps.now?.() ?? new Date(),
        slips: req.types.map((type) => ({ type, claims: claims[type], ttlSeconds: SLIP_TTL_SECONDS[type] })),
      },
      { store: deps.store, issuer: deps.issuer() },
    );
    return { status: 200, body: { slips } };
  } catch (e) {
    // Details go to the server log only; they may name env vars or database errors.
    console.error("issue failed:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "issuance failed" } };
  }
}
