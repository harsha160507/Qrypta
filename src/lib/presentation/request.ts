// Strict shape validation for sessions and presentations. Pure (no server imports):
// the verifier page, the wallet and the route handlers share it.
// Shape only: signatures, hashes and expiry are checked in verify.ts.
import type { ClaimType, Presentation, PresentationRequest, RequestedSlip, Seal, SlipBody, SlipPresentation } from "@/lib/types/slip";

export const CLAIM_TYPES = [
  "IdentityVerified",
  "AgeOver18",
  "IncomeRecordFY",
  "BankAccountVerified",
  "CityPin",
  "DrivingLicenceValid",
  "BackgroundCheckPassed",
] as const satisfies readonly ClaimType[];

/** Session ids: 16 random bytes, base64url (22 chars). */
export const SESSION_ID_RE = /^[A-Za-z0-9_-]{22}$/;
/** Claim (disclosure) names, e.g. ageOver18 or month_2026-04_band. */
export const CLAIM_NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;

export const MAX_REQUESTED_SLIPS = 4;
/** Required + optional names per slip: a full-year income request is 5 + 12 bands + 12 amounts = 29. */
export const MAX_CLAIMS_PER_SLIP = 32;
/** Two slips ≈ 20 KB as sent (each slip carries a 3,309-byte ML-DSA seal and a 1,952-byte key). */
export const MAX_PRESENTATION_BYTES = 64 * 1024;
export const MAX_SESSION_REQUEST_BYTES = 4 * 1024;
const MAX_SD = 64;
const MAX_DISCLOSURE_CHARS = 4096;
const MAX_B64U_CHARS = 8192; // longest legitimate value: ML-DSA-65 signature, 4,412 chars

export type ParseResult<T> = { ok: true; value: T } | { ok: false; error: string };

const B64U = /^[A-Za-z0-9_-]+$/;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function unknownKeys(o: Record<string, unknown>, allowed: readonly string[]): string[] {
  return Object.keys(o).filter((k) => !allowed.includes(k));
}

const isB64u = (v: unknown, max = MAX_B64U_CHARS): v is string => typeof v === "string" && v.length <= max && B64U.test(v);

function parseClaimList(v: unknown, what: string): ParseResult<string[]> {
  if (!Array.isArray(v)) return { ok: false, error: `${what} must be an array` };
  for (const c of v) {
    if (typeof c !== "string" || !CLAIM_NAME_RE.test(c)) return { ok: false, error: `bad claim name: ${String(c).slice(0, 40)}` };
  }
  if (new Set(v).size !== v.length) return { ok: false, error: "claim names must not repeat" };
  return { ok: true, value: [...(v as string[])] };
}

/**
 * `required` of POST /api/sessions: 1..4 distinct slip types. Each has 1+ required `claims`
 * and optionally `optional` claims (the holder may add them; e.g. exact income amounts),
 * at most 32 names per slip in total, no name in both lists.
 */
export function parseRequired(input: unknown): ParseResult<RequestedSlip[]> {
  if (!Array.isArray(input) || input.length === 0) return { ok: false, error: "required must be a non-empty array" };
  if (input.length > MAX_REQUESTED_SLIPS) return { ok: false, error: `at most ${MAX_REQUESTED_SLIPS} slip types per request` };
  const out: RequestedSlip[] = [];
  for (const r of input) {
    if (!isPlainObject(r)) return { ok: false, error: "each required entry must be {type, claims, optional?}" };
    const extra = unknownKeys(r, ["type", "claims", "optional"]);
    if (extra.length) return { ok: false, error: `unknown required field(s): ${extra.join(", ").slice(0, 80)}` };
    if (typeof r.type !== "string" || !(CLAIM_TYPES as readonly string[]).includes(r.type)) {
      return { ok: false, error: `unknown slip type: ${String(r.type).slice(0, 40)}` };
    }
    if (out.some((o) => o.type === r.type)) return { ok: false, error: "slip types must not repeat" };
    if (!Array.isArray(r.claims) || r.claims.length === 0) return { ok: false, error: "claims must be a non-empty array" };
    const claims = parseClaimList(r.claims, "claims");
    if (!claims.ok) return claims;
    const optional: ParseResult<string[]> = r.optional === undefined ? { ok: true, value: [] } : parseClaimList(r.optional, "optional");
    if (!optional.ok) return optional;
    if (claims.value.length + optional.value.length > MAX_CLAIMS_PER_SLIP) return { ok: false, error: `at most ${MAX_CLAIMS_PER_SLIP} claims per slip` };
    if (optional.value.some((c) => claims.value.includes(c))) return { ok: false, error: "a claim cannot be both required and optional" };
    out.push(optional.value.length ? { type: r.type as ClaimType, claims: claims.value, optional: optional.value } : { type: r.type as ClaimType, claims: claims.value });
  }
  return { ok: true, value: out };
}

export function parseSeal(v: unknown, name: string): ParseResult<Seal> {
  if (!isPlainObject(v)) return { ok: false, error: `${name} must be an object` };
  const extra = unknownKeys(v, ["ed25519", "mldsa65"]);
  if (extra.length) return { ok: false, error: `unknown ${name} field(s)` };
  // A half may be missing: verify.ts turns that into failed_seal / bad_holder_proof.
  if (v.ed25519 !== undefined && !isB64u(v.ed25519)) return { ok: false, error: `${name}.ed25519 must be base64url` };
  if (v.mldsa65 !== undefined && !isB64u(v.mldsa65)) return { ok: false, error: `${name}.mldsa65 must be base64url` };
  const seal: Partial<Seal> = {};
  if (v.ed25519 !== undefined) seal.ed25519 = v.ed25519 as string;
  if (v.mldsa65 !== undefined) seal.mldsa65 = v.mldsa65 as string;
  return { ok: true, value: seal as Seal };
}

const isInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/**
 * The signed body, field types only. Unknown fields are refused here (the issuer never
 * signs any), so the body that is verified is exactly the one that was parsed.
 */
export function parseSlipBody(v: unknown): ParseResult<SlipBody> {
  if (!isPlainObject(v)) return { ok: false, error: "body must be an object" };
  const extra = unknownKeys(v, ["iss", "sub", "iat", "exp", "type", "status", "_sd", "alg"]);
  if (extra.length) return { ok: false, error: "unknown body field(s)" };
  const { iss, sub, iat, exp, type, status, _sd, alg } = v;
  if (typeof iss !== "string" || iss.length === 0 || iss.length > 256) return { ok: false, error: "body.iss must be a string" };
  if (!isPlainObject(sub) || unknownKeys(sub, ["ed25519", "mldsa65"]).length) return { ok: false, error: "body.sub must be {ed25519, mldsa65}" };
  if (!isB64u(sub.ed25519) || (sub.mldsa65 !== undefined && !isB64u(sub.mldsa65))) return { ok: false, error: "body.sub keys must be base64url" };
  if (!isInt(iat) || !isInt(exp)) return { ok: false, error: "body.iat and body.exp must be integers" };
  if (typeof type !== "string" || !(CLAIM_TYPES as readonly string[]).includes(type)) return { ok: false, error: "body.type is unknown" };
  if (!isPlainObject(status) || unknownKeys(status, ["list", "index"]).length || typeof status.list !== "string" || status.list.length > 512 || !isInt(status.index)) {
    return { ok: false, error: "body.status must be {list, index}" };
  }
  if (!Array.isArray(_sd) || _sd.length > MAX_SD || !_sd.every((h) => isB64u(h, 64))) return { ok: false, error: "body._sd must be an array of hashes" };
  if (alg !== "Ed25519+ML-DSA-65" && alg !== "Ed25519") return { ok: false, error: "body.alg is unknown" };
  // Rebuild rather than pass through, so no prototype tricks or extra keys survive.
  const body: SlipBody = {
    iss,
    sub: sub.mldsa65 === undefined ? { ed25519: sub.ed25519 as string } : { ed25519: sub.ed25519 as string, mldsa65: sub.mldsa65 as string },
    iat,
    exp,
    type: type as ClaimType,
    status: { list: status.list, index: status.index as number },
    _sd: [...(_sd as string[])],
    alg,
  };
  return { ok: true, value: body };
}

function parseSlipPresentation(v: unknown): ParseResult<SlipPresentation> {
  if (!isPlainObject(v)) return { ok: false, error: "each slip must be an object" };
  const extra = unknownKeys(v, ["body", "seal", "disclosures"]);
  if (extra.length) return { ok: false, error: "unknown slip field(s)" };
  const body = parseSlipBody(v.body);
  if (!body.ok) return body;
  const seal = parseSeal(v.seal, "seal");
  if (!seal.ok) return seal;
  const d = v.disclosures;
  if (!Array.isArray(d) || d.length > MAX_SD || !d.every((x) => isB64u(x, MAX_DISCLOSURE_CHARS))) {
    return { ok: false, error: "disclosures must be an array of base64url strings" };
  }
  return { ok: true, value: { body: body.value, seal: seal.value, disclosures: [...(d as string[])] } };
}

/** POST /v/{sessionId} body. */
export function parsePresentation(input: unknown): ParseResult<Presentation> {
  if (!isPlainObject(input)) return { ok: false, error: "presentation must be a JSON object" };
  const extra = unknownKeys(input, ["v", "sessionId", "nonce", "verifierId", "slips", "holderProof"]);
  if (extra.length) return { ok: false, error: `unknown field(s): ${extra.join(", ").slice(0, 80)}` };
  if (input.v !== 1) return { ok: false, error: "unsupported presentation version" };
  if (typeof input.sessionId !== "string" || input.sessionId.length > 64) return { ok: false, error: "sessionId must be a string" };
  if (typeof input.nonce !== "string" || input.nonce.length > 128) return { ok: false, error: "nonce must be a string" };
  if (typeof input.verifierId !== "string" || input.verifierId.length > 128) return { ok: false, error: "verifierId must be a string" };
  if (!Array.isArray(input.slips) || input.slips.length === 0 || input.slips.length > MAX_REQUESTED_SLIPS) {
    return { ok: false, error: `slips must hold 1 to ${MAX_REQUESTED_SLIPS} slips` };
  }
  const slips: SlipPresentation[] = [];
  for (const s of input.slips) {
    const r = parseSlipPresentation(s);
    if (!r.ok) return r;
    slips.push(r.value);
  }
  const proof = parseSeal(input.holderProof, "holderProof");
  if (!proof.ok) return proof;
  return {
    ok: true,
    value: { v: 1, sessionId: input.sessionId, nonce: input.nonce, verifierId: input.verifierId, slips, holderProof: proof.value },
  };
}

/** GET /v/{sessionId} response, checked by the wallet before it shows anything. */
export function parsePresentationRequest(input: unknown, sessionId: string): ParseResult<PresentationRequest> {
  if (!isPlainObject(input)) return { ok: false, error: "request must be an object" };
  const { v, nonce, verifierId, verifierName, verifierCategory, required, expiresAt } = input;
  if (v !== 1) return { ok: false, error: "unsupported request version" };
  if (input.sessionId !== sessionId) return { ok: false, error: "request is for a different session" };
  if (!isB64u(nonce, 128)) return { ok: false, error: "request nonce is malformed" };
  for (const [k, s] of [["verifierId", verifierId], ["verifierName", verifierName], ["verifierCategory", verifierCategory]] as const) {
    if (typeof s !== "string" || s.length === 0 || s.length > 128) return { ok: false, error: `request ${k} is malformed` };
  }
  if (!isInt(expiresAt)) return { ok: false, error: "request expiresAt is malformed" };
  const req = parseRequired(required);
  if (!req.ok) return req;
  return {
    ok: true,
    value: {
      v: 1,
      sessionId,
      nonce,
      verifierId: verifierId as string,
      verifierName: verifierName as string,
      verifierCategory: verifierCategory as string,
      required: req.value,
      expiresAt,
    },
  };
}
