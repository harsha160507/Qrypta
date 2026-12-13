// POST /api/reissue logic (§7.7): upgrade a slip to the double seal and new hybrid holder keys
// with no KYC and no bank login. Dependencies injected so tests need no Supabase.
//
// The request proves itself: the bank's own old seal on the slip, a one-time nonce, the OLD
// holder key's signature over the new keys (swapping them breaks it) and both NEW keys'
// signatures (possession). Checks run in the order of §7.7 step 7:
//   1. own old seal (legacy one-seal slips: classicalVerify, only inside the migration window)
//   2. slip known, not revoked, not already upgraded, not expired
//   3. nonce fresh and unused (consumed here, whatever happens next)
//   4. sigOld against the old `sub` (both halves if it was hybrid)
//   5. sigNew against newHolderKeys (both halves)
// Then: re-seal the SAME `_sd` hashes, type and `exp` (the bank never sees claim values; the
// wallet keeps its disclosures) with `sub` = newHolderKeys, a new status index and alg hybrid;
// revoke the old slip with superseded_by = new id (one upgrade per slip: a second request
// finds it superseded); notify the worker (mock SMS). If the old slip is revoked or upgraded
// concurrently, or revoking it fails, the new slip is withdrawn.
import { canonicalize } from "@/lib/crypto/canonical";
import { classicalVerify } from "@/lib/crypto/classical";
import { utf8 } from "@/lib/crypto/encoding";
import { hybridVerify, LENGTHS } from "@/lib/crypto/hybrid";
import { parseSeal, parseSlipBody } from "@/lib/presentation/request";
import { slipIdFromBody } from "@/lib/slips/id";
import { buildBody, sealBody, slipRow, type IssuerSigner, type SlipStore } from "@/lib/slips/issue";
import { checkEd25519Point, checkKey } from "@/lib/slips/issue-request";
import type { SlipRegistry } from "@/lib/slips/registry";
import { HYBRID_ALG, type ClaimType, type HolderKeys, type Seal, type SlipBody } from "@/lib/types/slip";
import { isClassicalSlip, reissueMessage, type ReissueRequest } from "./message";
import { NONCE_RE } from "./nonces";
import { classicalWindowOpen } from "./policy";

/** Body ≈ 9 KB, old seal ≤ 4.5 KB, new keys 2.7 KB, two signatures ≤ 9 KB. */
export const MAX_REISSUE_REQUEST_BYTES = 32 * 1024;
/** The wallet's timestamp may differ from the bank's clock by at most this much. */
export const MAX_CLOCK_SKEW_MS = 5 * 60_000;

export interface ReissueDeps {
  store: SlipStore;
  registry: SlipRegistry;
  issuer: () => IssuerSigner & { publicKeys: Required<HolderKeys> };
  consumeNonce: (nonce: string, now: Date) => Promise<boolean>;
  /** From REISSUE_CLASSICAL_CUTOFF (policy.ts); null = classical upgrades refused. */
  classicalCutoff: Date | null;
  now?: () => Date;
  /** Rate limit per client address: false = 429. Omitted = no limit (tests). */
  allow?: () => boolean;
  onRevoked?: (listId: string) => void;
  /** Tell the worker through the bank's usual channel (mock: server log line). */
  notify?: (workerRef: string | null, message: string) => void;
}

export interface ReissuedSlip {
  id: string;
  body: SlipBody;
  seal: Seal;
}

export type ReissueResponse =
  | { status: 200; body: { slip: ReissuedSlip; supersedes: string; notice: string } }
  | { status: 400 | 403 | 404 | 409 | 413 | 429 | 500; body: { error: string; reason?: string } };

const fail = (status: 400 | 403 | 404 | 409, reason: string, error: string): ReissueResponse => ({ status, body: { error, reason } });

const isPlainObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const only = (o: Record<string, unknown>, keys: string[]) => Object.keys(o).every((k) => keys.includes(k));

type Parsed = { ok: true; value: { request: ReissueRequest; sigOld: Seal; sigNew: Seal } } | { ok: false; error: string };

export function parseReissue(input: unknown): Parsed {
  if (!isPlainObject(input) || !only(input, ["request", "sigOld", "sigNew"])) return { ok: false, error: "body must be {request, sigOld, sigNew}" };
  const r = input.request;
  if (!isPlainObject(r) || !only(r, ["oldSlip", "newHolderKeys", "nonce", "issuerId", "timestamp"])) {
    return { ok: false, error: "request must be {oldSlip, newHolderKeys, nonce, issuerId, timestamp}" };
  }
  if (!isPlainObject(r.oldSlip) || !only(r.oldSlip, ["body", "seal"])) return { ok: false, error: "oldSlip must be {body, seal}" };
  const body = parseSlipBody(r.oldSlip.body);
  if (!body.ok) return body;
  const seal = parseSeal(r.oldSlip.seal, "oldSlip.seal");
  if (!seal.ok) return seal;
  const k = r.newHolderKeys;
  if (!isPlainObject(k) || !only(k, ["ed25519", "mldsa65"])) return { ok: false, error: "newHolderKeys must be {ed25519, mldsa65}" };
  const keyErr =
    checkKey(k.ed25519, LENGTHS.ed25519.publicKey, "newHolderKeys.ed25519") ??
    checkEd25519Point(k.ed25519 as string) ??
    checkKey(k.mldsa65, LENGTHS.mldsa65.publicKey, "newHolderKeys.mldsa65");
  if (keyErr) return { ok: false, error: keyErr.replace("holder.ed25519", "newHolderKeys.ed25519") };
  if (typeof r.nonce !== "string" || !NONCE_RE.test(r.nonce)) return { ok: false, error: "nonce must come from GET /api/reissue/challenge" };
  if (typeof r.issuerId !== "string" || r.issuerId.length === 0 || r.issuerId.length > 256) return { ok: false, error: "issuerId must be a string" };
  if (typeof r.timestamp !== "number" || !Number.isSafeInteger(r.timestamp) || r.timestamp < 0) return { ok: false, error: "timestamp must be ms since epoch" };
  const sigOld = parseSeal(input.sigOld, "sigOld");
  if (!sigOld.ok) return sigOld;
  const sigNew = parseSeal(input.sigNew, "sigNew");
  if (!sigNew.ok) return sigNew;
  return {
    ok: true,
    value: {
      request: {
        oldSlip: { body: body.value, seal: seal.value },
        newHolderKeys: { ed25519: k.ed25519 as string, mldsa65: k.mldsa65 as string },
        nonce: r.nonce,
        issuerId: r.issuerId,
        timestamp: r.timestamp,
      },
      sigOld: sigOld.value,
      sigNew: sigNew.value,
    },
  };
}

/** The bank's own seal on the old slip: double seal, or (legacy) Ed25519 alone. */
function ownSealOk(body: SlipBody, seal: Seal, issuer: { id: string; publicKeys: Required<HolderKeys> }): boolean {
  if (body.iss !== issuer.id) return false;
  const msg = utf8(canonicalize(body));
  if (body.alg === HYBRID_ALG) return hybridVerify(msg, seal, issuer.publicKeys);
  // Legacy: exactly one seal. A stray ML-DSA half is refused rather than ignored.
  return body.alg === "Ed25519" && seal.mldsa65 === undefined && classicalVerify(msg, seal.ed25519, issuer.publicKeys.ed25519);
}

/** sigOld against the old `sub`: Ed25519 alone for a legacy key, both halves for a hybrid one. */
function oldKeySigOk(msg: Uint8Array, sigOld: Seal, sub: HolderKeys): boolean {
  if (sub.mldsa65) return hybridVerify(msg, sigOld, sub);
  return sigOld.mldsa65 === undefined && classicalVerify(msg, sigOld.ed25519, sub.ed25519);
}

const LABELS: Partial<Record<ClaimType, string>> = {
  AgeOver18: "Age over 18",
  DrivingLicenceValid: "Driving licence valid",
  IdentityVerified: "Identity verified",
  BankAccountVerified: "Bank account verified",
  IncomeRecordFY: "Income record",
};

export async function handleReissue(rawBody: string, deps: ReissueDeps): Promise<ReissueResponse> {
  if (new TextEncoder().encode(rawBody).length > MAX_REISSUE_REQUEST_BYTES) return { status: 413, body: { error: "request body too large" } };
  let json: unknown;
  try {
    json = JSON.parse(rawBody);
  } catch {
    return { status: 400, body: { error: "body must be JSON" } };
  }
  const parsed = parseReissue(json);
  if (!parsed.ok) return { status: 400, body: { error: parsed.error } };
  const { request, sigOld, sigNew } = parsed.value;
  if (deps.allow && !deps.allow()) return { status: 429, body: { error: "too many upgrade requests; try again later" } };

  let issuer: ReturnType<ReissueDeps["issuer"]>;
  try {
    issuer = deps.issuer();
  } catch (e) {
    console.error("reissue: issuer keys unavailable:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "upgrade failed" } };
  }
  if (request.issuerId !== issuer.id) return fail(400, "wrong_issuer", "this request is addressed to another issuer");

  const old = request.oldSlip.body;
  const now = deps.now?.() ?? new Date();
  const classical = isClassicalSlip(old);

  // 1. Our own seal on the old slip (the classical path only inside the migration window).
  if (classical && !classicalWindowOpen(deps.classicalCutoff, now)) {
    return fail(
      403,
      "classical_cutoff",
      "classical-only upgrades are closed (past REISSUE_CLASSICAL_CUTOFF); log in to your bank to bind new keys (no new KYC)",
    );
  }
  if (!ownSealOk(old, request.oldSlip.seal, issuer)) return fail(400, "bad_seal", "not a slip sealed by this bank");
  if (old.sub.ed25519 === request.newHolderKeys.ed25519 || old.sub.mldsa65 === request.newHolderKeys.mldsa65) {
    return fail(400, "same_keys", "newHolderKeys must be new keys, not the slip's current ones");
  }

  const oldId = slipIdFromBody(old); // recomputed, never sent
  try {
    // 2. Known, not revoked, not upgraded already, not expired.
    const rec = await deps.registry.getSlip(oldId);
    if (!rec) return fail(404, "unknown_slip", "the bank has no record of this slip");
    if (rec.supersededBy) return fail(409, "already_upgraded", "this slip was already upgraded or replaced; use the newer one");
    if (rec.revokedAt) return fail(409, "revoked", "this slip is revoked");
    if (old.exp * 1000 <= now.getTime()) return fail(409, "expired", "this slip has expired; log in to your bank for a new one");

    // 3. Fresh, unused nonce (consumed now, so it cannot be tried twice).
    if (Math.abs(request.timestamp - now.getTime()) > MAX_CLOCK_SKEW_MS) return fail(400, "stale", "request timestamp is too far from the bank's clock");
    if (!(await deps.consumeNonce(request.nonce, now))) return fail(409, "bad_nonce", "challenge expired or already used; fetch a new one");

    // 4 and 5. Old key over the new keys, then both new keys (possession).
    const msg = reissueMessage(request);
    if (!oldKeySigOk(msg, sigOld, old.sub)) {
      return fail(403, "bad_old_signature", "the old key's signature does not match this request (were the new keys changed?)");
    }
    if (!hybridVerify(msg, sigNew, request.newHolderKeys)) return fail(403, "bad_new_signature", "the new keys did not both sign this request");

    // Re-seal: same type, same `_sd` hashes, same exp; new sub, status index and double seal.
    const [status] = await deps.store.allocateStatusIndexes(1);
    const iat = Math.floor(now.getTime() / 1000);
    const body = buildBody({ iss: issuer.id, holder: request.newHolderKeys, type: old.type, iat, exp: old.exp, status, _sd: old._sd });
    const seal = sealBody(body, issuer.sk);
    const slip = { id: slipIdFromBody(body), body, seal };
    // The row keeps the OLD slip's issued_at (when the bank verified these facts), not the
    // re-seal time: supersede_income orders income slips by issued_at, so an upgrade racing a
    // newer month's issuance is still superseded by it (one live income slip per worker).
    await deps.store.insertSlips([{ ...slipRow({ ...slip, disclosures: [] }, rec.workerRef, rec.coversThrough), issued_at: rec.issuedAt }]);

    const withdraw = async () => {
      try {
        await deps.registry.revokeSlip(slip.id);
        deps.onRevoked?.(slip.body.status.list);
      } catch (e) {
        console.error("reissue: withdrawing the new slip failed:", e instanceof Error ? e.message : e);
      }
    };
    let outcome;
    try {
      outcome = await deps.registry.revokeSlip(oldId, slip.id);
    } catch (e) {
      console.error("reissue: revoking the old slip failed:", e instanceof Error ? e.message : e);
      await withdraw();
      return { status: 500, body: { error: "upgrade failed" } };
    }
    if (outcome !== "revoked") {
      await withdraw();
      if (outcome === "not_found") return fail(404, "unknown_slip", "the bank has no record of this slip");
      return outcome === "already_revoked"
        ? fail(409, "revoked", "this slip is revoked")
        : fail(409, "already_upgraded", "this slip was already upgraded or replaced; use the newer one");
    }
    deps.onRevoked?.(rec.status.list);

    const notice =
      `Your bank upgraded your "${LABELS[old.type] ?? old.type}" slip to the quantum-safe double seal and bound it to new keys. ` +
      `The old slip is revoked. If you did not ask for this, contact your bank.`;
    try {
      deps.notify?.(rec.workerRef, notice);
    } catch (e) {
      console.error("reissue: notice failed:", e instanceof Error ? e.message : e);
    }
    return { status: 200, body: { slip, supersedes: oldId, notice } };
  } catch (e) {
    console.error("reissue failed:", e instanceof Error ? e.message : e);
    return { status: 500, body: { error: "upgrade failed" } };
  }
}
