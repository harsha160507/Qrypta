// Handlers for POST /api/fraud/events (an external member verifier reports a verification)
// and GET /api/fraud/alerts (the operator dashboard). Dependencies injected so tests need no
// server; the route files only wire the live ones in.
import { safeEqual } from "@/lib/presentation/session-store";
import { FINGERPRINT_RE } from "./fingerprint";
import { isKnownCity } from "./geo";
import { recordEvent, type AlertRecord, type FraudStore } from "./log";
import { ALERT_THRESHOLD, EVENT_RESULTS, GEO_SOURCES, VERIFIER_CATEGORIES, type EventResult, type FraudScore, type GeoSource, type VerificationEvent, type VerifierCategory } from "./rules";

export const MAX_EVENT_BYTES = 2 * 1024;
export const VERIFIER_ID_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
/** Shown on the dashboard: enough to tell slips apart, not the whole fingerprint. */
export const FINGERPRINT_DISPLAY_CHARS = 12;
const EARLIEST_ISSUE_MS = Date.UTC(2024, 0, 1);
const CLOCK_SKEW_MS = 5 * 60_000;

export type HandlerResponse<T = unknown> = { status: number; body: T | { error: string } };
const err = (status: number, error: string): HandlerResponse<never> => ({ status, body: { error } });

const EVENT_KEYS = new Set(["slipFingerprint", "verifierId", "verifierCategory", "result", "geoHint", "geoSource", "viaVpn", "issuedAt"]);

/**
 * Strict parse of an external event. The fingerprint is computed by the member verifier
 * (it holds the key; the operator never sees slip ids). The timestamp is the operator's own
 * clock, never the sender's. A city must be one of the coarse known cities (geo.ts), so free
 * text (an address, a name) cannot be smuggled into the log.
 */
export function parseEvent(input: unknown, now: number): { ok: true; value: VerificationEvent } | { ok: false; error: string } {
  if (typeof input !== "object" || input === null || Array.isArray(input)) return { ok: false, error: "body must be a JSON object" };
  const o = input as Record<string, unknown>;
  const extra = Object.keys(o).filter((k) => !EVENT_KEYS.has(k));
  if (extra.length) return { ok: false, error: `unknown field(s): ${extra.join(", ").slice(0, 80)}` };
  if (typeof o.slipFingerprint !== "string" || !FINGERPRINT_RE.test(o.slipFingerprint)) return { ok: false, error: "slipFingerprint must be a 43-character base64url HMAC-SHA-256" };
  if (typeof o.verifierId !== "string" || !VERIFIER_ID_RE.test(o.verifierId)) return { ok: false, error: "verifierId must be 2-64 characters of a-z, 0-9, . _ -" };
  if (!VERIFIER_CATEGORIES.includes(o.verifierCategory as VerifierCategory)) return { ok: false, error: `verifierCategory must be one of ${VERIFIER_CATEGORIES.join(", ")}` };
  if (!EVENT_RESULTS.includes(o.result as EventResult)) return { ok: false, error: `result must be one of ${EVENT_RESULTS.join(", ")}` };
  const e: VerificationEvent = {
    slipFingerprint: o.slipFingerprint,
    verifierId: o.verifierId,
    verifierCategory: o.verifierCategory as VerifierCategory,
    result: o.result as EventResult,
    timestamp: now,
  };
  if (o.geoHint !== undefined || o.geoSource !== undefined) {
    if (!isKnownCity(o.geoHint)) return { ok: false, error: "geoHint must be a known city name" };
    if (!GEO_SOURCES.includes(o.geoSource as GeoSource)) return { ok: false, error: `geoSource must be one of ${GEO_SOURCES.join(", ")}` };
    e.geoHint = o.geoHint;
    e.geoSource = o.geoSource as GeoSource;
  }
  if (o.viaVpn !== undefined) {
    if (typeof o.viaVpn !== "boolean") return { ok: false, error: "viaVpn must be a boolean" };
    if (o.viaVpn) e.viaVpn = true;
  }
  if (o.issuedAt !== undefined) {
    if (typeof o.issuedAt !== "number" || !Number.isSafeInteger(o.issuedAt) || o.issuedAt < EARLIEST_ISSUE_MS || o.issuedAt > now + CLOCK_SKEW_MS) {
      return { ok: false, error: "issuedAt must be the slip's issuance time in ms" };
    }
    e.issuedAt = o.issuedAt;
  }
  return { ok: true, value: e };
}

export interface EventDeps {
  store: FraudStore;
  /** FRAUD_MEMBER_TOKEN; undefined = external reporting disabled (503). */
  memberToken: string | undefined;
  now?: () => number;
  sweep?: { last: number };
  /** Rate limit: false = 429. Omitted = no limit (tests). */
  allow?: () => boolean;
}

export type EventResponse = Omit<FraudScore, "block"> & { eventId: number; block: boolean };

/** FRAUD_MEMBER_TOKEN shorter than this (or containing whitespace) disables the route (503). */
export const MIN_MEMBER_TOKEN_LENGTH = 32;

/**
 * A configured token is usable only if it is at least `min` non-space characters with no
 * whitespace at all (a short or blank token could be guessed, and a token with spaces could
 * never be sent as one Bearer value): anything else counts as not configured (503).
 */
export function tokenConfigured(token: string | undefined, min: number): token is string {
  return !!token && token.length >= min && /^\S+$/.test(token);
}

/** The token of an `Authorization: Bearer <token>` header (scheme case-insensitive), or undefined. */
export function bearerToken(authorization: string | null | undefined): string | undefined {
  return authorization?.match(/^Bearer\s+(\S+)$/i)?.[1];
}

/** Member auth and rate limit, checked before the body is read. null = go ahead. */
export function checkEventAccess(authorization: string | null, deps: Pick<EventDeps, "memberToken" | "allow">): HandlerResponse<never> | null {
  // A short token could be guessed: treat it as not configured.
  if (!tokenConfigured(deps.memberToken, MIN_MEMBER_TOKEN_LENGTH)) return err(503, "external event reporting is not enabled on this operator");
  // Rate limit before the token check, so failed guesses count too.
  if (deps.allow && !deps.allow()) return err(429, "too many requests; try again later");
  const token = bearerToken(authorization);
  if (!token || !safeEqual(token, deps.memberToken)) return err(401, "member token required");
  return null;
}

/** OPERATOR_TOKEN shorter than this (or containing whitespace) closes the operator dashboard API (503). */
export const MIN_OPERATOR_TOKEN_LENGTH = 32;

/**
 * GET /api/fraud/alerts access: 503 (OPERATOR_TOKEN unset or short: fail closed, in dev too)
 * -> 429 (counted before the token check, so guesses are throttled) -> 401. null = go ahead.
 */
export function checkOperatorAccess(authorization: string | null, deps: { operatorToken: string | undefined; allow?: () => boolean }): HandlerResponse<never> | null {
  if (!tokenConfigured(deps.operatorToken, MIN_OPERATOR_TOKEN_LENGTH)) return err(503, "the operator dashboard is not enabled (set OPERATOR_TOKEN)");
  if (deps.allow && !deps.allow()) return err(429, "too many requests; try again later");
  const token = bearerToken(authorization);
  if (!token || !safeEqual(token, deps.operatorToken)) return err(401, "operator token required");
  return null;
}

/** POST /api/fraud/events. `authorization` is the raw Authorization header. */
export async function handlePostEvent(rawBody: string, authorization: string | null, deps: EventDeps): Promise<HandlerResponse<EventResponse>> {
  const denied = checkEventAccess(authorization, deps);
  if (denied) return denied;
  if (new TextEncoder().encode(rawBody).length > MAX_EVENT_BYTES) return err(413, "event too large");
  let json: unknown;
  try {
    json = JSON.parse(rawBody);
  } catch {
    return err(400, "body must be JSON");
  }
  const now = deps.now ?? Date.now;
  const parsed = parseEvent(json, now());
  if (!parsed.ok) return err(400, parsed.error);
  try {
    const scored = await recordEvent(parsed.value, deps.store, { now, sweep: deps.sweep });
    return { status: 201, body: { eventId: scored.eventId, score: scored.score, hits: scored.hits, alert: scored.alert, severity: scored.severity, block: scored.block } };
  } catch (e) {
    console.error("fraud event failed:", e instanceof Error ? e.message : e);
    return err(500, "fraud log unavailable");
  }
}

/** A log row as the dashboard shows it: fingerprint shortened, no store ids beyond the row's own. */
export type LogRow = Omit<VerificationEvent, "slipFingerprint"> & { fingerprint: string };
export type AlertView = Omit<AlertRecord, "slipFingerprint"> & { fingerprint: string };

export interface AlertsBody {
  threshold: number;
  alerts: AlertView[];
  events: LogRow[];
}

const short = (fp: string) => fp.slice(0, FINGERPRINT_DISPLAY_CHARS);

/** GET /api/fraud/alerts: newest alerts with the row that raised each, and the newest log rows. */
export async function handleListAlerts(deps: { store: FraudStore; allow?: () => boolean; limit?: number }): Promise<HandlerResponse<AlertsBody>> {
  if (deps.allow && !deps.allow()) return err(429, "too many requests");
  const limit = deps.limit ?? 50;
  try {
    const [alerts, events] = await Promise.all([deps.store.listAlerts(limit), deps.store.listEvents(limit)]);
    return {
      status: 200,
      body: {
        threshold: ALERT_THRESHOLD,
        alerts: alerts.map(({ slipFingerprint, ...a }) => ({ ...a, fingerprint: short(slipFingerprint) })),
        events: events.map(({ slipFingerprint, ...e }) => ({ ...e, fingerprint: short(slipFingerprint) })),
      },
    };
  } catch (e) {
    console.error("fraud alerts read failed:", e instanceof Error ? e.message : e);
    return err(500, "fraud log unavailable");
  }
}
