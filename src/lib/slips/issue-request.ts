// Strict validation of POST /api/issue bodies. Pure (no server imports), so the
// issuer page can share the type list and tests can call it directly.
import { ed25519 } from "@noble/curves/ed25519.js";
import { fromB64u, toB64u } from "@/lib/crypto/encoding";
import { LENGTHS } from "@/lib/crypto/hybrid";
import type { ClaimType } from "@/lib/types/slip";

/** Slip types /api/issue hands out in phase 2. IncomeRecordFY comes from /api/income/refresh (phase 5). */
export const ISSUABLE_TYPES = ["AgeOver18", "DrivingLicenceValid", "IdentityVerified", "BankAccountVerified"] as const satisfies readonly ClaimType[];
export type IssuableType = (typeof ISSUABLE_TYPES)[number];

/** Largest request body accepted (a request is ~3 KB: the ML-DSA-65 key is 2,603 base64url chars). */
export const MAX_ISSUE_REQUEST_BYTES = 16 * 1024;

export interface IssueRequest {
  workerId: string;
  holder: { ed25519: string; mldsa65: string };
  types: IssuableType[];
}

export type ParseResult<T> = { ok: true; value: T } | { ok: false; error: string };

const B64U = /^[A-Za-z0-9_-]+$/;
const WORKER_ID = /^[a-z0-9-]{1,32}$/;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function checkKey(v: unknown, len: number, name: string): string | null {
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

/** Reject Ed25519 keys that are not a canonical curve point or have small order. */
function checkEd25519Point(v: string): string | null {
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
  const allowed = new Set(["workerId", "holder", "types"]);
  const extra = Object.keys(input).filter((k) => !allowed.has(k));
  if (extra.length) return { ok: false, error: `unknown field(s): ${extra.join(", ")}` };

  const { workerId, holder, types } = input;
  if (typeof workerId !== "string" || !WORKER_ID.test(workerId)) return { ok: false, error: "workerId is invalid" };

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
  if (types.length > ISSUABLE_TYPES.length) return { ok: false, error: "too many types" };
  for (const t of types) {
    if (typeof t !== "string" || !(ISSUABLE_TYPES as readonly string[]).includes(t)) {
      return { ok: false, error: `type not issuable here: ${String(t).slice(0, 40)}` };
    }
  }
  if (new Set(types).size !== types.length) return { ok: false, error: "types must not repeat" };

  return {
    ok: true,
    value: {
      workerId,
      holder: { ed25519: holder.ed25519 as string, mldsa65: holder.mldsa65 as string },
      types: types as IssuableType[],
    },
  };
}
