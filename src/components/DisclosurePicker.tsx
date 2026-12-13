"use client";

// Shows what a verifier asks for and lets the worker share exactly that. The requested
// facts are preselected; nothing else can be selected (other facts stay on the phone).
// Unticking a requested fact is allowed, but the verifier then refuses the answer.
// Phase 5 adds the income slip: bands by default, exact amounts only on a second approval.
import { useMemo, useState } from "react";
import { SLIP_LABELS } from "@/components/SlipCard";
import type { RequestMatch } from "@/lib/presentation/build";
import type { ClaimType, PresentationRequest } from "@/lib/types/slip";

export type Selection = Partial<Record<ClaimType, string[]>>;

const fmt = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));

export default function DisclosurePicker({
  request,
  host,
  matches,
  busy,
  onShare,
  onDecline,
}: {
  request: PresentationRequest;
  host: string;
  matches: RequestMatch[];
  busy: boolean;
  onShare: (selection: Selection) => void;
  onDecline: () => void;
}) {
  const initial = useMemo(() => {
    const sel: Record<string, Set<string>> = {};
    for (const m of matches) sel[m.requested.type] = new Set(m.facts.map((f) => f.name));
    return sel;
  }, [matches]);
  const [sel, setSel] = useState(initial);
  const canShare = matches.every((m) => m.slip && m.missing.length === 0);
  const complete = matches.every((m) => m.requested.claims.every((c) => sel[m.requested.type]?.has(c)));

  const toggle = (type: string, name: string) =>
    setSel((s) => {
      const next = new Set(s[type]);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return { ...s, [type]: next };
    });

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
        const label = SLIP_LABELS[m.requested.type] ?? m.requested.type;
        const others = m.slip ? m.slip.disclosures.length - m.facts.length : 0;
        return (
          <section key={m.requested.type} className="rounded-xl border border-neutral-200 p-3">
            <h4 className="font-medium">{label}</h4>
            {!m.slip ? (
              <p className="mt-1 text-sm text-red-700">You have no valid {label} slip. Get it from your bank first.</p>
            ) : (
              <>
                <ul className="mt-2 space-y-1.5">
                  {m.facts.map((f) => (
                    <li key={f.name}>
                      <label className="flex items-center gap-3 text-sm">
                        <input type="checkbox" className="h-5 w-5" checked={sel[m.requested.type]?.has(f.name) ?? false} onChange={() => toggle(m.requested.type, f.name)} disabled={busy} />
                        <span className="font-mono text-neutral-600">{f.name}</span>
                        <span className="ml-auto break-all font-mono">{fmt(f.value)}</span>
                      </label>
                    </li>
                  ))}
                </ul>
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

      {canShare && !complete && <p className="text-sm text-amber-800">The verifier asked for every fact above and will refuse an incomplete answer.</p>}
      <div className="grid grid-cols-2 gap-2">
        <button type="button" className="rounded-xl border border-neutral-300 bg-white px-4 py-3 font-medium disabled:opacity-40" disabled={busy} onClick={onDecline}>
          Decline
        </button>
        <button
          type="button"
          className="rounded-xl bg-neutral-900 px-4 py-3 font-medium text-white disabled:opacity-40"
          disabled={busy || !canShare}
          onClick={() => onShare(Object.fromEntries(matches.map((m) => [m.requested.type, m.requested.claims.filter((c) => sel[m.requested.type]?.has(c))])))}
        >
          Share
        </button>
      </div>
      <p className="text-xs text-neutral-500">Sharing signs this request with both of your wallet keys (Ed25519 + ML-DSA-65), so it cannot be replayed elsewhere.</p>
    </div>
  );
}
