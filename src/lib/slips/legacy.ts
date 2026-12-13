// Legacy classical-only slips (demo seed for phase 7, §7.8 step 1). Before the double seal,
// the bank sealed slips with Ed25519 alone (alg "Ed25519") and bound them to an Ed25519-only
// holder key. Verifiers reject these (presentation needs both seals); the only thing they are
// good for is POST /api/reissue, which re-seals them without KYC.
//
// POST /api/issue/legacy recreates "last year's" slips for the demo: bank login required,
// claims from the bank's KYC record, iat backdated LEGACY_AGE_SECONDS, refused once the
// classical window has closed (such a slip could never be upgraded). Not a production route.
import { canonicalize } from "@/lib/crypto/canonical";
import { classicalSign } from "@/lib/crypto/classical";
import { utf8 } from "@/lib/crypto/encoding";
import { LENGTHS } from "@/lib/crypto/hybrid";
import { classicalWindowOpen } from "@/lib/reissue/policy";
import { makeDisclosure } from "@/lib/sd/disclosure";
import type { ClaimType, Slip, SlipBody, StatusRef } from "@/lib/types/slip";
import { slipIdFromBody } from "./id";
import type { IssuerSigner, SlipRow, SlipStore } from "./issue";
import { checkEd25519Point, checkKey, ISSUABLE_TYPES, type IssuableType } from "./issue-request";
import type { WorkerAuth } from "./revoke-handler";

export const LEGACY_ALG = "Ed25519" as const;
/** Issued "about ten months ago": still valid for ~2 more months, so it can be upgraded. */
export const LEGACY_AGE_SECONDS = 300 * 24 * 3600;
export const LEGACY_TTL_SECONDS = 365 * 24 * 3600;
export const MAX_LEGACY_REQUEST_BYTES = 1024;

export function buildLegacySlip(a: {
  iss: string;
  holderEd25519: string;
  type: ClaimType;
  claims: Record<string, unknown>;
  iat: number;
  exp: number;
  status: StatusRef;
  edSk: Uint8Array;
}): Slip {
  const disclosures = Object.keys(a.claims).map((name) => makeDisclosure(name, a.claims[name]));
  if (disclosures.length === 0) throw new Error("a slip needs at least one claim");
  const body: SlipBody = {
    iss: a.iss,
    sub: { ed25519: a.holderEd25519 },
    iat: a.iat,
    exp: a.exp,
    type: a.type,
    status: { list: a.status.list, index: a.status.index },
    _sd: disclosures.map((d) => d.hash).sort(),
    alg: LEGACY_ALG,
  };
  return {
    id: slipIdFromBody(body),
    body,
    seal: { ed25519: classicalSign(utf8(canonicalize(body)), a.edSk) },
    disclosures: disclosures.map((d) => d.encoded),
  };
}

export function legacySlipRow(slip: Slip, workerRef: string): SlipRow {
  const { body } = slip;
  return {
    id: slip.id,
    type: body.type,
    holder_ed25519: body.sub.ed25519,
    holder_mldsa65: null,
    status_list: body.status.list,
    status_index: body.status.index,
    alg: LEGACY_ALG,
    issued_at: new Date(body.iat * 1000).toISOString(),
    expires_at: new Date(body.exp * 1000).toISOString(),
    worker_ref: workerRef,
    covers_through: null,
  };
}

export interface LegacyIssueDeps {
  store: SlipStore;
  issuer: () => IssuerSigner;
  workerClaims: (workerId: string) => Record<IssuableType, Record<string, unknown>> | undefined;
  classicalCutoff: Date | null;
  now?: () => Date;
  allow?: (workerId: string) => boolean;
}

export type LegacyIssueResponse =
  | { status: 200; body: { slips: Slip[] } }
  | { status: 400 | 401 | 403 | 404 | 413 | 429 | 500; body: { error: string } };

/** Body: { holder: { ed25519 }, types: [KYC types] }. Income slips are not offered as legacy. */
export async function handleLegacyIssue(rawBody: string, deps: LegacyIssueDeps, auth: WorkerAuth | null): Promise<LegacyIssueResponse> {
  if (!auth) return { status: 401, body: { error: "bank login required" } };
  if (new TextEncoder().encode(rawBody).length > MAX_LEGACY_REQUEST_BYTES) return { status: 413, body: { error: "request body too large" } };
  let json: unknown;
  try {
    json = JSON.parse(rawBody);
  } catch {
    return { status: 400, body: { error: "body must be JSON" } };
  }
  if (typeof json !== "object" || json === null || Array.isArray(json)) return { status: 400, body: { error: "body must be a JSON object" } };
  const o = json as Record<string, unknown>;
  if (Object.keys(o).some((k) => k !== "holder" && k !== "types")) return { status: 400, body: { error: "body must be {holder: {ed25519}, types}" } };
  const holder = o.holder as Record<string, unknown> | null;
  if (typeof holder !== "object" || holder === null || Array.isArray(holder) || Object.keys(holder).some((k) => k !== "ed25519")) {
    return { status: 400, body: { error: "holder must be {ed25519} (a legacy key is Ed25519 only)" } };
  }
  const keyErr = checkKey(holder.ed25519, LENGTHS.ed25519.publicKey, "holder.ed25519") ?? checkEd25519Point(holder.ed25519 as string);
  if (keyErr) return { status: 400, body: { error: keyErr } };
  const types = o.types;
  if (!Array.isArray(types) || types.length === 0 || types.length > ISSUABLE_TYPES.length) return { status: 400, body: { error: "types must be a non-empty array" } };
  if (!types.every((t) => (ISSUABLE_TYPES as readonly unknown[]).includes(t)) || new Set(types).size !== types.length) {
    return { status: 400, body: { error: `types must be distinct, from ${ISSUABLE_TYPES.join(", ")}` } };
  }

  const now = deps.now?.() ?? new Date();
  if (!classicalWindowOpen(deps.classicalCutoff, now)) {
    return { status: 403, body: { error: "the classical migration window is closed; legacy slips are no longer issued" } };
  }
  const claims = deps.workerClaims(auth.workerId);
  if (!claims) return { status: 404, body: { error: "unknown worker" } };
  if (deps.allow && !deps.allow(auth.workerId)) return { status: 429, body: { error: "too many issue requests; try again later" } };

  try {
    const issuer = deps.issuer();
    const iat = Math.floor(now.getTime() / 1000) - LEGACY_AGE_SECONDS;
    const statuses = await deps.store.allocateStatusIndexes(types.length);
    const slips = (types as IssuableType[]).map((type, i) =>
      buildLegacySlip({
        iss: issuer.id,
        holderEd25519: holder.ed25519 as string,
        type,
        claims: claims[type],
        iat,
        exp: iat + LEGACY_TTL_SECONDS,
        status: statuses[i],
        edSk: issuer.sk.ed25519,
      }),
    );
    await deps.store.insertSlips(slips.map((s) => legacySlipRow(s, auth.workerId)));
    return { status: 200, body: { slips } };
  } catch (e) {
    console.error("legacy issue failed:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "issuance failed" } };
  }
}
