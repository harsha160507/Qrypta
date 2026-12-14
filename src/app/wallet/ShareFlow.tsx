"use client";
// "Scan to share" (§7.2): scan or paste the verifier's request link, read the request with
// GET /v/{id}, preselect the requested facts (exact amounts only after a second approval),
// sign with both holder keys and POST the presentation back to the same link.
import { useCallback, useEffect, useRef, useState } from "react";
import DisclosurePicker, { type Selection } from "@/components/DisclosurePicker";
import QrScanner from "@/components/QrScanner";
import { buildPresentation, matchRequest, parseRequestUrl, pickDisclosures, type RequestMatch } from "@/lib/presentation/build";
import { parsePresentationRequest } from "@/lib/presentation/request";
import { qrComparison, utf8Length } from "@/lib/presentation/size";
import type { PresentResponse } from "@/lib/presentation/session-handler";
import { readJson } from "@/lib/slips/check";
import type { ClaimType, PresentationRequest, Slip } from "@/lib/types/slip";
import type { OpenWallet } from "@/lib/wallet/vault";

type Step =
  | { kind: "input" }
  | { kind: "loading" }
  | { kind: "pick"; url: string; host: string; request: PresentationRequest; matches: RequestMatch[]; chosen: Partial<Record<ClaimType, string>> }
  | { kind: "sending" }
  | { kind: "sent"; result: PresentResponse; verifierName: string; bytes: number };

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

export default function ShareFlow({
  wallet,
  slips,
  initialRequest,
  onClose,
}: {
  wallet: OpenWallet;
  slips: Slip[];
  initialRequest: string | null;
  onClose: () => void;
}) {
  const [step, setStep] = useState<Step>({ kind: "input" });
  const [scanning, setScanning] = useState(false);
  const [pasted, setPasted] = useState("");
  const [error, setError] = useState<string | null>(null);

  const open = useCallback(
    async (input: string) => {
      setError(null);
      setScanning(false);
      setStep({ kind: "loading" });
      try {
        const { url, sessionId } = parseRequestUrl(input, window.location.origin);
        const res = await fetch(url, { headers: { Accept: "application/json" }, cache: "no-store" });
        const parsed = parsePresentationRequest(await readJson<unknown>(res, "read request"), sessionId);
        if (!parsed.ok) throw new Error(`The request is malformed: ${parsed.error}`);
        const matches = matchRequest(parsed.value.required, slips, wallet.holder.publicKeys);
        setStep({ kind: "pick", url, host: new URL(url).host, request: parsed.value, matches, chosen: {} });
      } catch (e) {
        setError(errText(e));
        setStep({ kind: "input" });
      }
    },
    [slips, wallet],
  );

  // A request link handed over by /wallet?request=... (same-phone flow or a camera app).
  const started = useRef(false);
  useEffect(() => {
    if (initialRequest && !started.current) {
      started.current = true;
      void open(initialRequest);
    }
  }, [initialRequest, open]);

  async function share(pick: Extract<Step, { kind: "pick" }>, selection: Selection) {
    setError(null);
    setStep({ kind: "sending" });
    try {
      const chosen = pick.matches.map((m) => {
        if (!m.slip) throw new Error(`No ${m.requested.type} slip to share.`);
        return { slip: m.slip, disclosures: pickDisclosures(m.slip, selection[m.requested.type] ?? []) };
      });
      const presentation = await buildPresentation(pick.request, chosen, wallet.holder);
      const body = JSON.stringify(presentation);
      const res = await fetch(pick.url, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body,
      });
      setStep({ kind: "sent", result: await readJson<PresentResponse>(res, "share"), verifierName: pick.request.verifierName, bytes: utf8Length(body) });
    } catch (e) {
      setError(errText(e));
      setStep(pick);
    }
  }

  return (
    <section className="space-y-3 rounded-2xl border border-neutral-200 bg-white p-4 shadow-sm">
      <div className="flex items-center justify-between">
        <h2 className="font-semibold">Share with a platform</h2>
        <button type="button" className="text-sm text-neutral-600 underline" onClick={onClose}>
          Close
        </button>
      </div>

      {step.kind === "input" && (
        <>
          {scanning ? (
            <QrScanner onScan={(text) => void open(text)} onCancel={() => setScanning(false)} />
          ) : (
            <button type="button" className="w-full rounded-xl bg-neutral-900 px-4 py-3 font-medium text-white" onClick={() => setScanning(true)}>
              Scan request QR
            </button>
          )}
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (pasted.trim()) void open(pasted);
            }}
          >
            <input
              className="min-w-0 flex-1 rounded-xl border border-neutral-300 bg-white px-3 py-2 text-sm"
              placeholder="…or paste the request link"
              aria-label="Request link"
              value={pasted}
              onChange={(e) => setPasted(e.target.value)}
            />
            <button type="submit" className="rounded-xl border border-neutral-300 px-3 py-2 text-sm disabled:opacity-40" disabled={!pasted.trim()}>
              Open
            </button>
          </form>
        </>
      )}

      {step.kind === "loading" && <p className="text-sm text-neutral-600">Reading the request…</p>}

      {step.kind === "pick" && (
        <DisclosurePicker
          key={step.matches.map((m) => m.slip?.id ?? "-").join(".")}
          onChooseSlip={(type, slipId) => {
            const chosen = { ...step.chosen, [type]: slipId };
            setStep({ ...step, chosen, matches: matchRequest(step.request.required, slips, wallet.holder.publicKeys, new Date(), chosen) });
          }}
          request={step.request}
          host={step.host}
          matches={step.matches}
          busy={false}
          onShare={(sel) => void share(step, sel)}
          onDecline={() => {
            setStep({ kind: "input" });
            onClose();
          }}
        />
      )}

      {step.kind === "sending" && <p className="text-sm text-neutral-600">Signing with both keys and sending…</p>}

      {step.kind === "sent" && (
        <div className={`rounded-xl p-3 text-sm ${step.result.result === "valid" ? "bg-emerald-50 text-emerald-900" : "bg-red-50 text-red-800"}`}>
          <p className="font-medium">
            {step.result.result === "valid" ? `Shared with ${step.verifierName}. They see a green check.` : `${step.verifierName} refused it: ${step.result.result.replace(/_/g, " ")}`}
          </p>
          <p className="mt-1">{step.result.detail}</p>
          <p className="mt-2 text-xs opacity-80">Presentation sent: {qrComparison(step.bytes)}. That is why the QR holds only a link.</p>
        </div>
      )}

      {error && <p className="rounded-xl bg-red-50 p-3 text-sm text-red-800">{error}</p>}
    </section>
  );
}
