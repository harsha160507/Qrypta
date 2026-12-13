// Strict validation of POST /api/issue bodies. Pure (no server imports), so the
// issuer page can share the type list and tests can call it directly.
import { ed25519 } from "@noble/curves/ed25519.js";
import { fromB64u, toB64u } from "@/lib/crypto/encoding";
import { LENGTHS } from "@/lib/crypto/hybrid";
import type { ClaimType } from "@/lib/types/slip";
import { isMonth } from "./income";

/** KYC slip types: claims come from the bank's KYC record (mock-workers.ts). */
export const ISSUABLE_TYPES = ["AgeOver18", "DrivingLicenceValid", "IdentityVerified", "BankAccountVerified"] as const satisfies readonly ClaimType[];
export type IssuableType = (typeof ISSUABLE_TYPES)[number];

/** The income slip (§7.1a): claims come from the bank's transactions; refreshed monthly via /api/income/refresh. */
export const INCOME_TYPE = "IncomeRecordFY" as const satisfies ClaimType;
/** Everything POST /api/issue accepts in `types`. */
export const ISSUE_REQUEST_TYPES = [...ISSUABLE_TYPES, INCOME_TYPE] as const;
export type IssueRequestType = (typeof ISSUE_REQUEST_TYPES)[number];

/** Largest request body accepted (a request is ~3 KB: the ML-DSA-65 key is 2,603 base64url chars). */
export const MAX_ISSUE_REQUEST_BYTES = 16 * 1024;

/**
 * The worker id is NOT part of the body: /api/issue takes it from the bank login
 * session (phase 3), so a body naming a worker is rejected as an unknown field.
 */
export interface IssueRequest {
  holder: { ed25519: string; mldsa65: string };
  types: IssueRequestType[];
  /**
   * Income slip only: last month it covers, "YYYY-MM". Omitted = the last completed month.
   * Demo option: an earlier month of the same FY, so /api/income/refresh can then be shown.
   * Shape is checked here; the range (never after the last completed month) in issue-handler.ts.
   */
  coversThrough?: string;
}

export type ParseResult<T> = { ok: true; value: T } | { ok: false; error: string };

const B64U = /^[A-Za-z0-9_-]+$/;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function checkKey(v: unknown, len: number, name: string): string | null {
  if (typeof v !== "string" || !B64U.test(v)) return `${name} must be a base64url string`;
  if (v.length !== Math.ceil((len * 4) / 3)) return `${name} must be ${len} bytes`;
  let bytes: Uint8Array;
  try {
    bytes = fromB64u(v);
  } catch {
    return `${name} must be a base64url string`;
  }
  if (bytes.length !== len) return `${name} must be ${len} bytes`;
  // Only the canonical encoding (no stray trailing bits), so one key has one string form.
  if (toB64u(bytes) !== v) return `${name} is not canonical base64url`;
  return null;
}

/** Reject Ed25519 keys that are not a canonical curve point or have small order. Error text says "holder.ed25519". */
export function checkEd25519Point(v: string): string | null {
  try {
    const p = ed25519.Point.fromBytes(fromB64u(v), false);
    if (p.isSmallOrder()) return "holder.ed25519 is a small-order point";
    return null;
  } catch {
    return "holder.ed25519 is not a valid Ed25519 public key";
  }
}

export function parseIssueRequest(input: unknown): ParseResult<IssueRequest> {
  if (!isPlainObject(input)) return { ok: false, error: "body must be a JSON object" };
  const allowed = new Set(["holder", "types", "coversThrough"]);
  const extra = Object.keys(input).filter((k) => !allowed.has(k));
  if (extra.length) return { ok: false, error: `unknown field(s): ${extra.join(", ")}` };

  const { holder, types, coversThrough } = input;

  if (!isPlainObject(holder)) return { ok: false, error: "holder must be an object {ed25519, mldsa65}" };
  const holderExtra = Object.keys(holder).filter((k) => k !== "ed25519" && k !== "mldsa65");
  if (holderExtra.length) return { ok: false, error: `unknown holder field(s): ${holderExtra.join(", ")}` };
  const edErr = checkKey(holder.ed25519, LENGTHS.ed25519.publicKey, "holder.ed25519");
  if (edErr) return { ok: false, error: edErr };
  const pointErr = checkEd25519Point(holder.ed25519 as string);
  if (pointErr) return { ok: false, error: pointErr };
  const pqErr = checkKey(holder.mldsa65, LENGTHS.mldsa65.publicKey, "holder.mldsa65");
  if (pqErr) return { ok: false, error: pqErr };

  if (!Array.isArray(types) || types.length === 0) return { ok: false, error: "types must be a non-empty array" };
  if (types.length > ISSUE_REQUEST_TYPES.length) return { ok: false, error: "too many types" };
  for (const t of types) {
    if (typeof t !== "string" || !(ISSUE_REQUEST_TYPES as readonly string[]).includes(t)) {
      return { ok: false, error: `type not issuable here: ${String(t).slice(0, 40)}` };
    }
  }
  if (new Set(types).size !== types.length) return { ok: false, error: "types must not repeat" };

  if (coversThrough !== undefined) {
    if (!types.includes(INCOME_TYPE)) return { ok: false, error: "coversThrough is only for the IncomeRecordFY slip" };
    if (!isMonth(coversThrough)) return { ok: false, error: "coversThrough must be a month, YYYY-MM" };
  }

  return {
    ok: true,
    value: {
      holder: { ed25519: holder.ed25519 as string, mldsa65: holder.mldsa65 as string },
      types: types as IssueRequestType[],
      ...(coversThrough !== undefined ? { coversThrough: coversThrough as string } : {}),
    },
  };
}
