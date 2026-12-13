"use client";

// Shows what a verifier asks for and lets the worker share exactly that. Required facts and
// optional facts (e.g. an income slip's month bands) are preselected; facts outside the
// request cannot be selected at all. Exact amounts (needsSecondApproval) are never
// preselected: they stay hidden until the worker taps a separate "Approve" button, even if
// the verifier asked for them. Unticking a required fact is allowed, but the verifier then
// refuses the answer. When the wallet holds several versions of a slip (an income slip and
// the one it superseded), the worker can pick which to share.
import { useMemo, useState } from "react";
import { SLIP_LABELS } from "@/components/SlipCard";
import type { RequestedFact, RequestMatch } from "@/lib/presentation/build";
import { initialTicks, shareSelection, type Selection } from "@/lib/presentation/selection";
import { decodeDisclosure } from "@/lib/sd/disclosure";
import { needsSecondApproval } from "@/lib/slips/income";
import type { ClaimType, PresentationRequest, Slip } from "@/lib/types/slip";

export type { Selection };

const fmt = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));

function versionLabel(slip: Slip, i: number): string {
  let covers = "";
  for (const d of slip.disclosures) {
    try {
      const [, name, value] = decodeDisclosure(d);
      if (name === "coversThrough") covers = ` · covers through ${String(value)}`;
    } catch {
      /* skip */
    }
  }
  const issued = new Date(slip.body.iat * 1000).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  return `${i === 0 ? "Latest" : "Older (superseded?)"} · issued ${issued}${covers}`;
}

export default function DisclosurePicker({
  request,
  host,
  matches,
  busy,
  onShare,
  onDecline,
  onChooseSlip,
}: {
  request: PresentationRequest;
  host: string;
  matches: RequestMatch[];
  busy: boolean;
  onShare: (selection: Selection) => void;
  onDecline: () => void;
  /** Pick another held version of a slip type (by recomputed slip id). */
  onChooseSlip?: (type: ClaimType, slipId: string) => void;
}) {
  const initial = useMemo(() => initialTicks(matches), [matches]);
  const [sel, setSel] = useState(initial);
  const [approved, setApproved] = useState<Record<string, boolean>>({});
  const canShare = matches.every((m) => m.slip && m.missing.length === 0);
  const complete = matches.every((m) => m.requested.claims.every((c) => sel[m.requested.type]?.has(c)));

  const toggle = (type: string, name: string) =>
    setSel((s) => {
      const next = new Set(s[type]);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return { ...s, [type]: next };
    });

  const approve = (type: string, facts: RequestedFact[]) => {
    setApproved((a) => ({ ...a, [type]: true }));
    setSel((s) => ({ ...s, [type]: new Set([...(s[type] ?? []), ...facts.map((f) => f.name)]) }));
  };

  const row = (type: string, f: RequestedFact, optional: boolean) => (
    <li key={f.name}>
      <label className="flex items-center gap-3 text-sm">
        <input type="checkbox" className="h-5 w-5" checked={sel[type]?.has(f.name) ?? false} onChange={() => toggle(type, f.name)} disabled={busy} />
        <span className="font-mono text-neutral-600">
          {f.name}
          {optional && <span className="ml-1 font-sans text-xs text-neutral-400">optional</span>}
        </span>
        <span className="ml-auto break-all font-mono">{fmt(f.value)}</span>
      </label>
    </li>
  );

  return (
    <div className="space-y-4 rounded-2xl border border-neutral-200 bg-white p-4 shadow-sm">
      <div>
        <p className="text-xs uppercase tracking-wide text-neutral-500">Request from</p>
        <h3 className="text-lg font-semibold">{request.verifierName}</h3>
        <p className="font-mono text-xs text-neutral-500">
          {host} · {request.verifierCategory.replace(/_/g, " ")} · expires {new Date(request.expiresAt).toLocaleTimeString()}
        </p>
      </div>

      {matches.map((m) => {
        const type = m.requested.type;
        const label = SLIP_LABELS[type] ?? type;
        const normal = [...m.facts.map((f) => [f, false] as const), ...m.optionalFacts.map((f) => [f, true] as const)].filter(([f]) => !needsSecondApproval(f.name));
        const gated = [...m.facts, ...m.optionalFacts].filter((f) => needsSecondApproval(f.name));
        const chosen = sel[type]?.size ?? 0;
        const others = m.slip ? m.slip.disclosures.length - chosen : 0;
        return (
          <section key={type} className="rounded-xl border border-neutral-200 p-3">
            <h4 className="font-medium">{label}</h4>
            {m.options.length > 1 && m.slip && onChooseSlip && (
              <label className="mt-2 block text-xs text-neutral-600">
                Version to share
                <select
                  className="mt-1 w-full rounded-lg border border-neutral-300 bg-white px-2 py-1.5 text-sm"
                  value={m.slip.id}
                  disabled={busy}
                  onChange={(e) => onChooseSlip(type, e.target.value)}
                >
                  {m.options.map((o, i) => (
                    <option key={o.id} value={o.id}>
                      {versionLabel(o, i)}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {!m.slip ? (
              <p className="mt-1 text-sm text-red-700">You have no valid {label} slip. Get it from your bank first.</p>
            ) : (
              <>
                <ul className="mt-2 space-y-1.5">{normal.map(([f, optional]) => row(type, f, optional))}</ul>
                {gated.length > 0 &&
                  (approved[type] ? (
                    <div className="mt-3 rounded-lg bg-amber-50 p-2">
                      <p className="text-xs font-medium text-amber-900">Exact amounts (you approved sharing these):</p>
                      <ul className="mt-1 space-y-1.5">{gated.map((f) => row(type, f, !m.requested.claims.includes(f.name)))}</ul>
                    </div>
                  ) : (
                    <div className="mt-3 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
                      <p>
                        {request.verifierName} also asks for your exact amounts ({gated.length} fact{gated.length === 1 ? "" : "s"}). Only the bands above are
                        shared unless you approve.
                      </p>
                      <button
                        type="button"
                        className="mt-2 w-full rounded-lg border border-amber-400 bg-white px-3 py-2 font-medium disabled:opacity-40"
                        disabled={busy}
                        onClick={() => approve(type, gated)}
                      >
                        Approve sharing exact amounts
                      </button>
                    </div>
                  ))}
                {m.missing.length > 0 && <p className="mt-2 text-sm text-red-700">Your slip does not hold: {m.missing.join(", ")}</p>}
                {others > 0 && (
                  <p className="mt-2 text-xs text-neutral-500">
                    {others} other fact{others === 1 ? "" : "s"} in this slip stay{others === 1 ? "s" : ""} on your phone.
                  </p>
                )}
              </>
            )}
          </section>
        );
      })}

      {canShare && !complete && <p className="text-sm text-amber-800">The verifier requires every fact not marked optional and will refuse an incomplete answer.</p>}
      <div className="grid grid-cols-2 gap-2">
        <button type="button" className="rounded-xl border border-neutral-300 bg-white px-4 py-3 font-medium disabled:opacity-40" disabled={busy} onClick={onDecline}>
          Decline
        </button>
        <button
          type="button"
          className="rounded-xl bg-neutral-900 px-4 py-3 font-medium text-white disabled:opacity-40"
          disabled={busy || !canShare}
          onClick={() => onShare(shareSelection(matches, sel, approved))}
        >
          Share
        </button>
      </div>
      <p className="text-xs text-neutral-500">Sharing signs this request with both of your wallet keys (Ed25519 + ML-DSA-65), so it cannot be replayed elsewhere.</p>
    </div>
  );
}
