"use client";

// Verifier screen (§7.2-7.3): pick a demo platform, create a session, show the request QR
// (only https://<host>/v/{sessionId}), poll for the result, show red/green and the facts.
import { useCallback, useEffect, useRef, useState } from "react";
import RequestQr from "@/components/RequestQr";
import { SLIP_LABELS } from "@/components/SlipCard";
import VerifyResult from "@/components/VerifyResult";
import type { CreatedSession, PollBody } from "@/lib/presentation/session-handler";
import type { SessionOutcome } from "@/lib/presentation/session-store";
import { LISTED_VERIFIERS } from "@/lib/presentation/verifiers";
import { readJson } from "@/lib/slips/check";
import { needsSecondApproval, parseMonthClaim } from "@/lib/slips/income";

const POLL_MS = 1500;

/** Month facts are summarised ("12 month bands, 12 exact amounts (worker approves)"); others listed. */
function optionalSummary(names: string[]): string {
  const bands = names.filter((n) => parseMonthClaim(n)?.part === "band").length;
  const amounts = names.filter((n) => needsSecondApproval(n)).length;
  const rest = names.filter((n) => !parseMonthClaim(n));
  return [
    bands ? `${bands} month bands` : "",
    amounts ? `${amounts} exact monthly amounts (only if the worker approves)` : "",
    ...rest,
  ]
    .filter(Boolean)
    .join(", ");
}

type View =
  | { kind: "idle" }
  | { kind: "waiting"; session: CreatedSession; url: string; state: "pending" | "verifying" }
  | { kind: "done"; session: CreatedSession; outcome: SessionOutcome }
  | { kind: "expired"; session: CreatedSession };

export default function VerifyPage() {
  const [verifierId, setVerifierId] = useState(LISTED_VERIFIERS[0].id);
  const [view, setView] = useState<View>({ kind: "idle" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const verifier = LISTED_VERIFIERS.find((v) => v.id === verifierId)!;
  const pollRef = useRef(0); // bumps to cancel an older poll loop

  const start = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const session = await readJson<CreatedSession>(
        await fetch("/api/sessions", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ verifierId: verifier.id, required: verifier.request }),
        }),
        "create session",
      );
      setView({ kind: "waiting", session, url: `${window.location.origin}${session.path}`, state: "pending" });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [verifier]);

  // Poll the session while waiting.
  const waitingId = view.kind === "waiting" ? view.session.sessionId : null;
  useEffect(() => {
    if (view.kind !== "waiting") return;
    const session = view.session;
    const ticket = ++pollRef.current;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const res = await fetch(`/api/sessions/${session.sessionId}`, { headers: { "X-Poll-Token": session.pollToken }, cache: "no-store" });
        if (ticket !== pollRef.current) return;
        if (res.status === 404 || res.status === 403) {
          // Gone (e.g. the server restarted: sessions live in memory). Stop polling.
          setView({ kind: "expired", session });
          return;
        }
        const body = await readJson<PollBody>(res, "poll");
        if (ticket !== pollRef.current) return;
        if (body.status === "done") return setView({ kind: "done", session, outcome: body.outcome });
        if (body.status === "expired") return setView({ kind: "expired", session });
        setView((v) => (v.kind === "waiting" && v.session.sessionId === session.sessionId && v.state !== body.status ? { ...v, state: body.status } : v));
      } catch (e) {
        if (ticket !== pollRef.current) return;
        setError(e instanceof Error ? e.message : String(e));
      }
      timer = setTimeout(tick, POLL_MS);
    };
    timer = setTimeout(tick, POLL_MS);
    return () => {
      pollRef.current++;
      clearTimeout(timer);
    };
    // Restart only when the session changes, not on every state update.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [waitingId]);

  return (
    <main className="mx-auto max-w-2xl px-4 pb-12 pt-6">
      <header className="mb-6">
        <h1 className="text-2xl font-semibold">Verifier</h1>
        <p className="text-sm text-neutral-600">A gig platform asks a worker&apos;s wallet for specific facts and checks both seals.</p>
      </header>

      <section className="space-y-3 rounded-2xl border border-neutral-200 bg-white p-4 shadow-sm">
        <label className="block text-sm font-medium" htmlFor="verifier">
          Platform
        </label>
        <select
          id="verifier"
          className="w-full rounded-xl border border-neutral-300 bg-white px-3 py-2"
          value={verifierId}
          disabled={view.kind === "waiting"}
          onChange={(e) => {
            setVerifierId(e.target.value);
            setView({ kind: "idle" });
          }}
        >
          {LISTED_VERIFIERS.map((v) => (
            <option key={v.id} value={v.id}>
              {v.name}
            </option>
          ))}
        </select>
        <div className="text-sm">
          <p className="text-neutral-600">Asks for:</p>
          <ul className="mt-1 list-inside list-disc">
            {verifier.request.map((r) => (
              <li key={r.type}>
                {SLIP_LABELS[r.type]}: <span className="font-mono text-xs">{r.claims.join(", ")}</span>
                {r.optional && r.optional.length > 0 && (
                  <span className="block pl-5 text-xs text-neutral-600">
                    optional: {optionalSummary(r.optional)}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
        <button
          type="button"
          className="w-full rounded-xl bg-neutral-900 px-4 py-3 font-medium text-white disabled:opacity-40"
          disabled={busy}
          onClick={start}
        >
          {view.kind === "idle" ? "Create request QR" : "New request"}
        </button>
      </section>

      {view.kind === "waiting" && (
        <section className="mt-6 flex flex-col items-center gap-3 rounded-2xl border border-neutral-200 bg-white p-5 shadow-sm">
          <p className="font-medium">{view.state === "verifying" ? "Checking the presentation…" : "Scan with the Qrypta wallet"}</p>
          {/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/.test(view.url) && (
            <p className="mb-3 rounded-xl bg-amber-50 p-3 text-sm text-amber-900">This QR points at localhost, which the phone cannot reach. Open /verify through the tunnel URL (the same host as the phone&apos;s wallet).</p>
          )}
          <RequestQr url={view.url} />
          <p className="text-center text-xs text-neutral-500">
            The QR holds only this link; the wallet fetches the request and posts its answer to it. Expires{" "}
            {new Date(view.session.expiresAt).toLocaleTimeString()}.
          </p>
          <a className="text-sm underline" href={`/wallet?request=${encodeURIComponent(view.session.path)}`} target="_blank" rel="noopener">
            Same device? Open in wallet
          </a>
        </section>
      )}

      {view.kind === "expired" && (
        <p className="mt-6 rounded-2xl bg-amber-50 p-4 text-amber-900">This request expired without an answer. Create a new one.</p>
      )}

      {view.kind === "done" && (
        <section className="mt-6">
          <VerifyResult outcome={view.outcome} />
        </section>
      )}

      {error && <p className="mt-4 rounded-xl bg-red-50 p-3 text-sm text-red-800">{error}</p>}
    </main>
  );
}
