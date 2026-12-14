"use client";

// Red/green result: which checks passed, which one failed, and only the disclosed facts.
// An income slip's months are drawn by IncomeChart instead of listed.
import IncomeChart from "@/components/IncomeChart";
import { SLIP_LABELS } from "@/components/SlipCard";
import { qrComparison } from "@/lib/presentation/size";
import { parseMonthClaim } from "@/lib/slips/income";
import type { SessionOutcome } from "@/lib/presentation/session-store";
import { CHECK_ORDER, type CheckId } from "@/lib/presentation/verify";
import type { ClaimType } from "@/lib/types/slip";

const CHECK_LABELS: Record<CheckId, string> = {
  issuer_seals: "Issuer seals: Ed25519 + ML-DSA-65",
  disclosures: "Facts match the sealed hashes, exactly as requested",
  expiry: "Not expired",
  holder_proof: "Holder proof: this session's nonce, both holder signatures",
  status: "Not revoked (status list)",
};

const RESULT_TEXT: Record<SessionOutcome["result"], string> = {
  valid: "Verified",
  failed_seal: "Rejected: issuer seal failed",
  bad_disclosure: "Rejected: facts do not match the request or the seal",
  expired: "Rejected: slip expired",
  bad_holder_proof: "Rejected: holder proof failed",
  revoked: "Rejected: slip revoked",
  error: "Verification error",
};

/** The fraud log's verdict on this verification, for the verifier only. */
function FraudBanner({ fraud }: { fraud: NonNullable<SessionOutcome["fraud"]> }) {
  if (fraud.status === "unavailable") {
    return <p className="mt-3 rounded-xl bg-amber-50 p-3 text-sm text-amber-900">Fraud log unavailable: this check was not scored.</p>;
  }
  if (fraud.alert) {
    return (
      <div className="mt-3 rounded-xl border-2 border-red-600 bg-red-600 p-4 text-white" role="alert">
        <p className="text-lg font-semibold">
          Fraud alert{fraud.severity === "critical" ? " (critical)" : ""}: score {fraud.score}
        </p>
        <ul className="mt-1 space-y-0.5 text-sm">
          {fraud.hits.map((h) => (
            <li key={h.rule}>
              <span className="font-semibold">{h.name}</span> +{h.score}: {h.detail}
            </li>
          ))}
        </ul>
        <p className="mt-2 text-xs text-red-100">From the shared fraud log: only a keyed slip fingerprint, verifier, time and result are logged.</p>
      </div>
    );
  }
  if (fraud.hits.length === 0) return <p className="mt-3 text-xs text-neutral-500">Fraud log: no signals.</p>;
  return (
    <p className="mt-3 text-xs text-neutral-600">
      Fraud log: score {fraud.score}, below the alert threshold ({fraud.hits.map((h) => `${h.name} +${h.score}`).join(", ")}).
    </p>
  );
}

const fmt = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));

export default function VerifyResult({ outcome }: { outcome: SessionOutcome }) {
  const ok = outcome.result === "valid";
  const byId = new Map(outcome.checks.map((c) => [c.id, c.ok]));
  return (
    <>
      {outcome.fraud && outcome.fraud.status === "ok" && outcome.fraud.alert && <FraudBanner fraud={outcome.fraud} />}
      <div className={`mt-3 rounded-2xl border-2 p-5 ${ok ? "border-emerald-500 bg-emerald-50" : "border-red-500 bg-red-50"}`}>
        <div className="flex items-center gap-3">
          <span className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-full text-2xl text-white ${ok ? "bg-emerald-600" : "bg-red-600"}`}>{ok ? "✓" : "✗"}</span>
          <div>
            <p className={`text-xl font-semibold ${ok ? "text-emerald-900" : "text-red-900"}`}>{RESULT_TEXT[outcome.result] ?? outcome.result}</p>
            <p className="text-sm text-neutral-700">{outcome.detail}</p>
          </div>
        </div>

        {outcome.checks.length > 0 && (
          <ul className="mt-4 space-y-1 text-sm">
            {CHECK_ORDER.map((id) => {
              const r = byId.get(id);
              // null on a valid result can only be the status row without a status-list hook.
              const status = r === true ? "pass" : r === false ? "fail" : ok ? "unchecked" : "skip";
              return (
                <li key={id} className="flex items-center gap-2">
                  <span
                    className={`inline-flex w-14 justify-center rounded-full px-2 py-0.5 text-xs font-medium ${
                      { pass: "bg-emerald-200 text-emerald-900", fail: "bg-red-200 text-red-900", unchecked: "bg-amber-100 text-amber-900", skip: "bg-neutral-200 text-neutral-600" }[status]
                    }`}
                  >
                    {{ pass: "pass", fail: "FAIL", unchecked: "skipped", skip: "not run" }[status]}
                  </span>
                  <span>{CHECK_LABELS[id]}</span>
                </li>
              );
            })}
          </ul>
        )}

        {ok && (
          <div className="mt-4">
            {outcome.claims.IncomeRecordFY && (
              <div className="mb-3">
                <IncomeChart facts={outcome.claims.IncomeRecordFY} />
                <details className="mt-1 text-sm">
                  <summary className="cursor-pointer text-neutral-600">Monthly facts as a table</summary>
                  <table className="mt-1 w-full">
                    <tbody>
                      {Object.entries(outcome.claims.IncomeRecordFY)
                        .filter(([name]) => parseMonthClaim(name))
                        .map(([name, value]) => (
                          <tr key={name} className="border-t border-emerald-200">
                            <td className="py-1 pr-3 font-mono">{name}</td>
                            <td className="py-1 font-mono font-semibold">{fmt(value)}</td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </details>
              </div>
            )}
            <p className="text-sm font-medium">Facts received (nothing else was sent):</p>
            <table className="mt-1 w-full text-sm">
              <tbody>
                {Object.entries(outcome.claims).flatMap(([type, facts]) =>
                  Object.entries(facts ?? {})
                    .filter(([name]) => type !== "IncomeRecordFY" || !parseMonthClaim(name))
                    .map(([name, value]) => (
                    <tr key={`${type}.${name}`} className="border-t border-emerald-200">
                      <td className="py-1 pr-3 text-neutral-600">{SLIP_LABELS[type as ClaimType] ?? type}</td>
                      <td className="py-1 pr-3 font-mono">{name}</td>
                      <td className="break-all py-1 font-mono font-semibold">{fmt(value)}</td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          </div>
        )}
        {typeof outcome.presentationBytes === "number" && (
          <p className="mt-3 text-xs text-neutral-600">Presentation received: {qrComparison(outcome.presentationBytes)}. The QR only carried the link.</p>
        )}
      </div>
      {outcome.fraud && !(outcome.fraud.status === "ok" && outcome.fraud.alert) && <FraudBanner fraud={outcome.fraud} />}
    </>
  );
}
