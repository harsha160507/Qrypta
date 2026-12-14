"use client";

// Shows a slip: type, issuer, issue/expiry dates, both seals checked in the browser
// against the issuer keys from /api/issuer/keys, holder key fingerprints, the slip id
// recomputed from the body (a sent id is never trusted), its status-list bit, and the byte
// sizes of its parts against what one QR code can hold.
import { useMemo } from "react";
import { sha256 } from "@noble/hashes/sha2.js";
import { fromB64u, toB64u } from "@/lib/crypto/encoding";
import { decodeDisclosure } from "@/lib/sd/disclosure";
import { formatBytes, QR_MAX_BYTES, qrComparison, slipSizes } from "@/lib/presentation/size";
import { checkSlip, type IssuerInfo } from "@/lib/slips/check";
import type { ClaimType, HolderKeys, Slip } from "@/lib/types/slip";

export const SLIP_LABELS: Record<ClaimType, string> = {
  IdentityVerified: "Identity verified",
  AgeOver18: "Age over 18",
  IncomeRecordFY: "Income record (FY)",
  BankAccountVerified: "Bank account verified",
  CityPin: "City / PIN code",
  DrivingLicenceValid: "Driving licence valid",
  BackgroundCheckPassed: "Background check passed",
};

/** Short, human-comparable fingerprint of a base64url public key. */
export function keyFingerprint(b64u: string | undefined): string {
  if (!b64u) return "none";
  try {
    return toB64u(sha256(fromB64u(b64u))).slice(0, 10);
  } catch {
    return "invalid";
  }
}

const fmtDate = (s: number) => new Date(s * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });

function Mark({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${ok ? "bg-emerald-100 text-emerald-800" : "bg-red-100 text-red-800"}`}>
      {ok ? "✓" : "✗"} {label}
    </span>
  );
}

export default function SlipCard({
  slip,
  issuer,
  holder,
  legacyHolder,
  revoked,
  superseded,
  onRemove,
}: {
  slip: Slip;
  issuer: IssuerInfo | null;
  holder?: Required<HolderKeys>;
  /** The wallet's old classical key (phase 7): legacy slips are checked against it. */
  legacyHolder?: string;
  /** From the issuer's status list: true = revoked, false = not, null/undefined = unknown. */
  revoked?: boolean | null;
  /** A newer slip of the same type is held (e.g. last month's income slip). */
  superseded?: boolean;
  onRemove?: () => void;
}) {
  const check = useMemo(() => {
    if (!issuer) return null;
    try {
      return checkSlip(slip, issuer, { holder, legacyHolder });
    } catch {
      return null;
    }
  }, [slip, issuer, holder, legacyHolder]);

  const claims = useMemo(() => {
    try {
      return slip.disclosures.map((d) => decodeDisclosure(d)).map(([, name, value]) => ({ name, value }));
    } catch {
      return [];
    }
  }, [slip]);

  const legacy = check?.legacy;
  const sealOk = legacy ? legacy.sealOk : check?.sealsOk;
  const base = !issuer
    ? "checking"
    : !check
      ? "invalid"
      : check.ok
        ? "valid"
        : legacy?.ok
          ? "classical only"
          : check.expired && sealOk
            ? "expired"
            : "invalid";
  const usable = base === "valid" || base === "classical only";
  const status = usable && revoked ? "revoked" : base === "valid" && superseded ? "superseded" : base;
  const badge = {
    checking: "bg-neutral-100 text-neutral-600",
    valid: "bg-emerald-100 text-emerald-800",
    "classical only": "bg-amber-100 text-amber-800",
    expired: "bg-amber-100 text-amber-800",
    superseded: "bg-amber-100 text-amber-800",
    revoked: "bg-red-100 text-red-800",
    invalid: "bg-red-100 text-red-800",
  }[status];
  const covers = claims.find((c) => c.name === "coversThrough")?.value;
  const sizes = useMemo(() => {
    try {
      return slipSizes(slip);
    } catch {
      return null;
    }
  }, [slip]);

  return (
    <article className="rounded-2xl border border-neutral-200 bg-white p-4 shadow-sm">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="font-semibold">{SLIP_LABELS[slip.body.type] ?? slip.body.type}</h3>
          <p className="truncate font-mono text-xs text-neutral-500">
            {slip.body.type}
            {typeof covers === "string" ? ` · covers through ${covers}` : ""}
          </p>
        </div>
        <span className={`shrink-0 rounded-full px-2 py-0.5 text-xs font-medium ${badge}`}>{status}</span>
      </div>

      <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
        <dt className="text-neutral-500">Issuer</dt>
        <dd className="truncate font-mono text-xs leading-5">{slip.body.iss}</dd>
        <dt className="text-neutral-500">Issued</dt>
        <dd>{fmtDate(slip.body.iat)}</dd>
        <dt className="text-neutral-500">Expires</dt>
        <dd>{fmtDate(slip.body.exp)}</dd>
        <dt className="text-neutral-500">Bound to</dt>
        <dd className="truncate font-mono text-xs leading-5">
          Ed25519 {keyFingerprint(slip.body.sub.ed25519)}
          {slip.body.sub.mldsa65 ? ` · ML-DSA-65 ${keyFingerprint(slip.body.sub.mldsa65)}` : " · no ML-DSA-65 key"}
        </dd>
        <dt className="text-neutral-500">Seals</dt>
        <dd className="text-xs leading-5">
          {slip.seal.mldsa65 ? "2 of 2 (Ed25519 + ML-DSA-65)" : "1 of 2 (Ed25519 only)"} · status #{slip.body.status.index}
          {revoked === true ? " revoked" : ""}
        </dd>
      </dl>

      <div className="mt-3 flex flex-wrap gap-1.5">
        {check ? (
          <>
            {legacy ? (
              <>
                <Mark ok={legacy.sealOk} label="Ed25519 seal" />
                <span className="inline-flex items-center gap-1 rounded-full bg-neutral-100 px-2 py-0.5 text-xs font-medium text-neutral-600">
                  no ML-DSA-65 seal (1 of 2)
                </span>
              </>
            ) : (
              <>
                <Mark ok={check.seals.ed25519} label="Ed25519 seal" />
                <Mark ok={check.seals.mldsa65} label="ML-DSA-65 seal" />
              </>
            )}
            {!check.issuerKnown && <Mark ok={false} label="unknown issuer" />}
            <Mark ok={check.disclosuresOk} label="facts match _sd" />
            {legacy
              ? legacy.boundToLegacyKey !== undefined && <Mark ok={legacy.boundToLegacyKey} label="bound to old classical key" />
              : check.boundToHolder !== undefined && <Mark ok={check.boundToHolder} label="bound to this wallet" />}
          </>
        ) : (
          <span className="text-xs text-neutral-500">{issuer ? "Could not check this slip." : "Fetching issuer keys…"}</span>
        )}
      </div>

      <details className="mt-3 text-sm">
        <summary className="cursor-pointer text-neutral-600">Facts and keys</summary>
        <table className="mt-2 w-full text-xs">
          <tbody>
            {claims.map((c) => (
              <tr key={c.name} className="border-t border-neutral-100">
                <td className="py-1 pr-3 font-mono text-neutral-600">{c.name}</td>
                <td className="break-all py-1 font-mono">{JSON.stringify(c.value)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
          <dt className="text-neutral-500">Holder Ed25519</dt>
          <dd className="font-mono">{keyFingerprint(slip.body.sub.ed25519)}</dd>
          <dt className="text-neutral-500">Holder ML-DSA-65</dt>
          <dd className="font-mono">{slip.body.sub.mldsa65 ? keyFingerprint(slip.body.sub.mldsa65) : "none (classical-only key)"}</dd>
          <dt className="text-neutral-500">Slip id</dt>
          <dd className="break-all font-mono">{check?.id ?? "…"}</dd>
          <dt className="text-neutral-500">Status</dt>
          <dd className="font-mono">
            list {slip.body.status.list} #{slip.body.status.index} · {revoked === true ? "revoked" : revoked === false ? "not revoked" : "not checked"}
          </dd>
          <dt className="text-neutral-500">Algorithm</dt>
          <dd className="font-mono">{slip.body.alg}</dd>
        </dl>
      </details>
      {sizes && (
        <details className="mt-1 text-sm">
          <summary className="cursor-pointer text-neutral-600">Sizes</summary>
          <table className="mt-2 w-full text-xs">
            <tbody>
              {(
                [
                  ["Signed body (canonical JSON)", sizes.body],
                  ["Ed25519 seal", sizes.sealEd25519],
                  ["ML-DSA-65 seal", sizes.sealMldsa65],
                  ["Holder Ed25519 key", sizes.holderEd25519],
                  ["Holder ML-DSA-65 key", sizes.holderMldsa65],
                  [`Disclosures (${sizes.disclosureCount})`, sizes.disclosures],
                  ["Whole slip as stored", sizes.slip],
                ] as const
              ).map(([label, n]) => (
                <tr key={label} className="border-t border-neutral-100">
                  <td className="py-1 pr-3 text-neutral-600">{label}</td>
                  <td className="py-1 text-right font-mono">{n ? formatBytes(n) : "none"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-1 text-xs text-neutral-500">
            Largest QR code: {formatBytes(QR_MAX_BYTES)}. This slip alone is {qrComparison(sizes.slip)}, so the QR carries only a link; seals and keys are counted as raw bytes,
            the rest as sent (base64url JSON).
          </p>
        </details>
      )}
      {onRemove && (
        <button type="button" className="mt-2 text-xs text-red-700 underline" onClick={onRemove}>
          Remove this {status === "superseded" || status === "revoked" ? status : ""} slip from the phone
        </button>
      )}
    </article>
  );
}
