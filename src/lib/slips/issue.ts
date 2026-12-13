// Build and double-seal slips on the issuer side (§7.1).
// buildBody/sealBody/buildSlip/slipRow are pure (unit-testable without Supabase);
// issueSlips wires them to a SlipStore (status index allocation + `slips` index rows).
import { canonicalize } from "@/lib/crypto/canonical";
import { utf8 } from "@/lib/crypto/encoding";
import { hybridSign, type HybridSecretKeys } from "@/lib/crypto/hybrid";
import { makeDisclosure } from "@/lib/sd/disclosure";
import { HYBRID_ALG, type ClaimType, type SealAlg, type HolderKeys, type Seal, type Slip, type SlipBody, type StatusRef } from "@/lib/types/slip";
import { slipIdFromBody } from "./id";

/** The `slips` table row. Ids, public keys, status and dates only: never claim values. */
export interface SlipRow {
  id: string;
  type: ClaimType;
  holder_ed25519: string;
  /** Null only on legacy classical-only slips (slips/legacy.ts). */
  holder_mldsa65: string | null;
  status_list: string;
  status_index: number;
  alg: SealAlg;
  issued_at: string;
  expires_at: string;
  /** Pseudonymous worker id at the bank (mock KYC record id, never a name); null if not tied to a login. */
  worker_ref: string | null;
  /**
   * Income slips only: the last month covered, "YYYY-MM" (a period label, like expires_at; no
   * amount or band). Lets the bank refuse an older income slip while a later one is live.
   */
  covers_through: string | null;
}

export interface SlipStore {
  /** Reserve `count` fresh, never-used bits in the issuer's status list, all at once. */
  allocateStatusIndexes(count: number): Promise<StatusRef[]>;
  /** Write all rows in one statement: all or nothing. */
  insertSlips(rows: SlipRow[]): Promise<void>;
}

export interface IssuerSigner {
  id: string;
  sk: HybridSecretKeys;
}

export interface BodyArgs {
  iss: string;
  holder: Required<HolderKeys>;
  type: ClaimType;
  iat: number; // seconds since epoch
  exp: number; // seconds since epoch
  status: StatusRef;
  _sd: string[];
}

/** The signed body, exactly per the slip format. `_sd` is sorted so hash order says nothing about which claim is which. */
export function buildBody(a: BodyArgs): SlipBody {
  if (typeof a.iss !== "string" || a.iss.length === 0) throw new Error("iss is required");
  if (!a.holder?.ed25519 || !a.holder?.mldsa65) throw new Error("holder needs both ed25519 and mldsa65 keys");
  if (!Number.isSafeInteger(a.iat) || !Number.isSafeInteger(a.exp) || a.exp <= a.iat) throw new Error("iat/exp must be integers with exp > iat");
  if (typeof a.status?.list !== "string" || a.status.list.length === 0 || !Number.isSafeInteger(a.status.index) || a.status.index < 0) {
    throw new Error("status must be {list, index >= 0}");
  }
  if (!Array.isArray(a._sd) || a._sd.length === 0) throw new Error("a slip needs at least one disclosure hash");
  return {
    iss: a.iss,
    sub: { ed25519: a.holder.ed25519, mldsa65: a.holder.mldsa65 },
    iat: a.iat,
    exp: a.exp,
    type: a.type,
    status: { list: a.status.list, index: a.status.index },
    _sd: [...a._sd].sort(),
    alg: HYBRID_ALG,
  };
}

/** Double seal over the canonical body (also used to re-seal on upgrade, phase 7). */
export function sealBody(body: SlipBody, sk: HybridSecretKeys): Seal {
  return hybridSign(utf8(canonicalize(body)), sk);
}

export type BuildSlipArgs = Omit<BodyArgs, "_sd"> & { claims: Record<string, unknown>; sk: HybridSecretKeys };

/** claims -> disclosures -> `_sd`, build the body, double seal. */
export function buildSlip(a: BuildSlipArgs): Slip {
  const names = Object.keys(a.claims ?? {});
  if (names.length === 0) throw new Error("a slip needs at least one claim");
  const disclosures = names.map((name) => makeDisclosure(name, a.claims[name]));
  const body = buildBody({ ...a, _sd: disclosures.map((d) => d.hash) });
  return { id: slipIdFromBody(body), body, seal: sealBody(body, a.sk), disclosures: disclosures.map((d) => d.encoded) };
}

/** The index row for Supabase, built field by field from the body so no claim value can leak in. */
export function slipRow(slip: Slip, workerRef: string | null = null, coversThrough: string | null = null): SlipRow {
  const { body } = slip;
  if (!body.sub.mldsa65) throw new Error("phase 2 slips are always hybrid");
  return {
    id: slip.id,
    type: body.type,
    holder_ed25519: body.sub.ed25519,
    holder_mldsa65: body.sub.mldsa65,
    status_list: body.status.list,
    status_index: body.status.index,
    alg: HYBRID_ALG,
    issued_at: new Date(body.iat * 1000).toISOString(),
    expires_at: new Date(body.exp * 1000).toISOString(),
    worker_ref: workerRef,
    covers_through: coversThrough,
  };
}

export interface SlipRequest {
  type: ClaimType;
  claims: Record<string, unknown>;
  ttlSeconds: number;
  /** Income slips: recorded in the row's covers_through (see SlipRow). */
  coversThrough?: string;
}

/**
 * Issue several slips to one holder: reserve all status indexes in one step, build and
 * seal every slip in memory, then write all rows in one insert. Any failure before the
 * insert writes nothing (at worst some status bits stay unused).
 */
export async function issueSlips(
  args: { holder: Required<HolderKeys>; slips: SlipRequest[]; now?: Date; workerRef?: string },
  deps: { store: SlipStore; issuer: IssuerSigner },
): Promise<Slip[]> {
  if (!Array.isArray(args.slips) || args.slips.length === 0) throw new Error("nothing to issue");
  for (const s of args.slips) {
    if (!Number.isSafeInteger(s.ttlSeconds) || s.ttlSeconds <= 0) throw new Error("ttlSeconds must be a positive integer");
    if (Object.keys(s.claims ?? {}).length === 0) throw new Error("a slip needs at least one claim");
  }
  const iat = Math.floor((args.now ?? new Date()).getTime() / 1000);
  const statuses = await deps.store.allocateStatusIndexes(args.slips.length);
  if (statuses.length !== args.slips.length) throw new Error("status index allocation returned the wrong count");
  const slips = args.slips.map((s, i) =>
    buildSlip({
      iss: deps.issuer.id,
      holder: args.holder,
      type: s.type,
      claims: s.claims,
      iat,
      exp: iat + s.ttlSeconds,
      status: statuses[i],
      sk: deps.issuer.sk,
    }),
  );
  await deps.store.insertSlips(slips.map((s, i) => slipRow(s, args.workerRef ?? null, args.slips[i].coversThrough ?? null)));
  return slips;
}

/** Single-slip convenience wrapper around issueSlips. */
export async function issueSlip(
  args: SlipRequest & { holder: Required<HolderKeys>; now?: Date; workerRef?: string },
  deps: { store: SlipStore; issuer: IssuerSigner },
): Promise<Slip> {
  const [slip] = await issueSlips({ holder: args.holder, now: args.now, workerRef: args.workerRef, slips: [args] }, deps);
  return slip;
}
