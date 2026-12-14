// Handlers for POST /api/sessions, GET /api/sessions/{id}, GET and POST /v/{id}, with their
// dependencies injected (store, issuer public keys, clock, rate limits) so tests need no
// server. The route files only wire the real dependencies in.
import type { FraudSummary } from "@/lib/fraud/log";
import type { FraudRecorder, SlipOutcome } from "@/lib/fraud/recorder";
import type { EventResult } from "@/lib/fraud/rules";
import type { IssuerInfo } from "@/lib/slips/check";
import { slipIdFromBody } from "@/lib/slips/id";
import type { Presentation } from "@/lib/types/slip";
import type { PresentationRequest, StatusRef } from "@/lib/types/slip";
import { MAX_PRESENTATION_BYTES, MAX_SESSION_REQUEST_BYTES, parsePresentation, parseRequired, SESSION_ID_RE } from "./request";
import { safeEqual, type SessionOutcome, type SessionStore, type VerifierSession } from "./session-store";
import { getVerifier } from "./verifiers";
import { verifyPresentation, type VerifyOutcome } from "./verify";

export interface SessionDeps {
  store: SessionStore;
  /** Issuer id and PUBLIC keys only (issuerPublicInfo on the server). */
  issuer: () => IssuerInfo;
  now?: () => Date;
  /** Rate limit: false = refuse with 429. Omitted = no limit (tests). */
  allow?: () => boolean;
  /** Status-list hook (slips/server.ts issuerGlobals().isRevoked), passed through to verifyPresentation. */
  isRevoked?: (ref: StatusRef) => Promise<boolean>;
  /**
   * Fraud log (fraud/server.ts fraudGlobals().record): one event per slip after every
   * well-formed presentation, whatever the verdict. Omitted = no fraud log (some tests).
   * Never changes the verdict; its summary goes only to the verifier's poll, not the wallet.
   */
  fraud?: FraudRecorder;
}

export type HandlerResponse<T = unknown> = { status: number; body: T | { error: string } };

const err = (status: number, error: string): HandlerResponse<never> => ({ status, body: { error } });

function parseJson(raw: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch {
    return { ok: false };
  }
}

const byteLength = (s: string) => new TextEncoder().encode(s).length;

export interface CreatedSession {
  sessionId: string;
  pollToken: string;
  /** Path of the request URL; the page adds its own origin for the QR. */
  path: string;
  verifier: { id: string; name: string; category: string };
  required: VerifierSession["required"];
  expiresAt: number;
}

/** POST /api/sessions. Body: { verifierId, required: [{type, claims, optional?}] }. */
export function handleCreateSession(rawBody: string, deps: Pick<SessionDeps, "store" | "allow">): HandlerResponse<CreatedSession> {
  if (byteLength(rawBody) > MAX_SESSION_REQUEST_BYTES) return err(413, "request body too large");
  const json = parseJson(rawBody);
  if (!json.ok) return err(400, "body must be JSON");
  const input = json.value;
  if (typeof input !== "object" || input === null || Array.isArray(input)) return err(400, "body must be a JSON object");
  const extra = Object.keys(input).filter((k) => k !== "verifierId" && k !== "required");
  if (extra.length) return err(400, `unknown field(s): ${extra.join(", ").slice(0, 80)}`);
  const { verifierId, required } = input as Record<string, unknown>;
  // The verifier and its category come from the server's list, never from the body.
  const verifier = getVerifier(verifierId);
  if (!verifier) return err(400, "unknown verifierId");
  const req = parseRequired(required);
  if (!req.ok) return err(400, req.error);
  // A verifier may only ask for facts on its own list, so the name the wallet shows
  // cannot be borrowed to ask for something else. Facts it lists as optional stay optional.
  for (const r of req.value) {
    const allowed = verifier.request.find((a) => a.type === r.type);
    const any = new Set([...(allowed?.claims ?? []), ...(allowed?.optional ?? [])]);
    if (!allowed || r.claims.some((c) => !allowed.claims.includes(c)) || (r.optional ?? []).some((c) => !any.has(c))) {
      return err(400, `${verifier.id} may not ask for ${r.type}`.slice(0, 120));
    }
  }
  if (deps.allow && !deps.allow()) return err(429, "too many sessions; try again later");

  const s = deps.store.create(verifier, req.value);
  if (!s) return err(503, "too many open sessions; try again in a few minutes");
  return {
    status: 201,
    body: {
      sessionId: s.id,
      pollToken: s.pollToken,
      path: `/v/${s.id}`,
      verifier: { id: verifier.id, name: verifier.name, category: verifier.category },
      required: s.required,
      expiresAt: s.expiresAt,
    },
  };
}

export type PollBody =
  | { status: "expired" }
  | { status: "pending" | "verifying"; expiresAt: number }
  | { status: "done"; outcome: SessionOutcome };

/** GET /api/sessions/{id}: the creating verifier polls with its poll token. */
export function handlePollSession(sessionId: string, pollToken: string | null, deps: Pick<SessionDeps, "store">): HandlerResponse<PollBody> {
  if (!SESSION_ID_RE.test(sessionId)) return err(404, "no such session");
  const found = deps.store.get(sessionId);
  if (!found.ok) return found.reason === "expired" ? { status: 200, body: { status: "expired" } } : err(404, "no such session");
  const s = found.session;
  if (!pollToken || !safeEqual(pollToken, s.pollToken)) return err(403, "wrong poll token");
  if (s.state === "done") return { status: 200, body: { status: "done", outcome: s.outcome! } };
  return { status: 200, body: { status: s.state, expiresAt: s.expiresAt } };
}

/** GET /v/{id}: the wallet reads what is asked. Only open (pending) sessions answer. */
export function handleGetRequest(sessionId: string, deps: Pick<SessionDeps, "store">): HandlerResponse<PresentationRequest> {
  if (!SESSION_ID_RE.test(sessionId)) return err(404, "no such request");
  const found = deps.store.get(sessionId);
  if (!found.ok) return found.reason === "expired" ? err(410, "this request has expired; ask for a new QR") : err(404, "no such request");
  const s = found.session;
  if (s.state !== "pending") return err(409, "this request has already been answered");
  return {
    status: 200,
    body: {
      v: 1,
      sessionId: s.id,
      nonce: s.nonce,
      verifierId: s.verifier.id,
      verifierName: s.verifier.name,
      verifierCategory: s.verifier.category,
      required: s.required,
      expiresAt: s.expiresAt,
    },
  };
}

export interface PresentResponse {
  result: SessionOutcome["result"];
  detail: string;
}

/**
 * POST /v/{id}: verify a presentation. A well-formed presentation uses the session up,
 * whatever the outcome (single use). A malformed body (400) does not.
 */
export async function handlePresent(sessionId: string, rawBody: string, deps: SessionDeps): Promise<HandlerResponse<PresentResponse>> {
  if (!SESSION_ID_RE.test(sessionId)) return err(404, "no such request");
  if (deps.allow && !deps.allow()) return err(429, "too many presentations; try again later");
  if (byteLength(rawBody) > MAX_PRESENTATION_BYTES) return err(413, "presentation too large");
  const json = parseJson(rawBody);
  if (!json.ok) return err(400, "body must be JSON");
  const parsed = parsePresentation(json.value);
  if (!parsed.ok) return err(400, parsed.error);

  // Issuer keys first: a server misconfiguration must not use the session up.
  let issuer: IssuerInfo;
  try {
    issuer = deps.issuer();
  } catch (e) {
    console.error("present: issuer keys unavailable:", e instanceof Error ? e.message : e);
    return err(500, "verification unavailable");
  }

  const claim = deps.store.claim(sessionId); // synchronous: no await before this point matters
  if (!claim.ok) {
    if (claim.reason === "used") return err(409, "this request has already been answered");
    if (claim.reason === "expired") return err(410, "this request has expired; ask for a new QR");
    return err(404, "no such request");
  }
  const s = claim.session;

  let outcome: SessionOutcome;
  let verdict: VerifyOutcome | null = null;
  try {
    const v = await verifyPresentation(parsed.value, {
      sessionId: s.id,
      nonce: s.nonce,
      verifierId: s.verifier.id,
      required: s.required,
      issuer,
      now: deps.now?.(),
      isRevoked: deps.isRevoked,
    });
    verdict = v;
    // slipIds stay out of the session record: only their fingerprints reach the fraud log.
    outcome = { result: v.result, detail: v.detail, checks: v.checks, claims: v.claims };
  } catch (e) {
    console.error("present: verification threw:", e instanceof Error ? e.message : e);
    outcome = { result: "error", detail: "verification error", checks: [], claims: {} };
  }
  // Verifier poll only (the wallet measured what it sent itself).
  outcome = { ...outcome, presentationBytes: byteLength(rawBody) };
  if (deps.fraud) {
    let fraud: FraudSummary;
    try {
      fraud = await deps.fraud(slipOutcomes(parsed.value, verdict), { id: s.verifier.id, category: s.verifier.category, site: s.verifier.site });
    } catch (e) {
      console.error("present: fraud log failed:", e instanceof Error ? e.message : e);
      fraud = { status: "unavailable" };
    }
    outcome = { ...outcome, fraud };
  }
  deps.store.complete(s.id, outcome);
  // The wallet gets the verdict only: the fraud score is for the verifier.
  return { status: 200, body: { result: outcome.result, detail: outcome.detail } };
}

/**
 * One fraud-log outcome per presented slip. A failure that belongs to one slip (its seal,
 * a disclosure, expiry, revocation) is logged against that slip; the other slips get
 * "rejected". Presentation-wide failures (holder proof) are logged against every slip.
 * A status list that could not be read, or a verifier crash, is "error" (never "revoked",
 * so an outage cannot raise revoked-replay alerts). Slip ids are recomputed from the bodies,
 * also when the seal failed: tampering one byte gives a new id, but a slip whose seal was
 * stripped or corrupted keeps its id, so probing it is linked to the real slip.
 * issuedAt (body.iat) is used only when that slip's issuer seal verified.
 */
export function slipOutcomes(p: Presentation, v: VerifyOutcome | null): SlipOutcome[] {
  return p.slips.map((slip, i) => {
    const slipId = v?.slipIds[i] ?? slipIdFromBody(slip.body);
    if (!v) return { slipId, result: "error" };
    const sealOk = !(v.result === "failed_seal" && (v.failedSlip === undefined || i >= v.failedSlip));
    let result: EventResult;
    if (v.statusUnavailable) result = "error";
    else if (v.result === "valid" || v.failedSlip === undefined || v.failedSlip === i) result = v.result;
    else result = "rejected";
    return sealOk ? { slipId, result, issuedAt: slip.body.iat * 1000 } : { slipId, result };
  });
}
