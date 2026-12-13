"use client";

// Neutral fraud-log operator dashboard (§7.4-7.5). In the demo, this app's Supabase database
// plays the operator run by the verifiers (never the issuer). Polls every 3 s.
import { useEffect, useState } from "react";
import AlertList from "@/components/AlertList";
import type { AlertsBody } from "@/lib/fraud/handlers";
import { readJson } from "@/lib/slips/check";

const POLL_MS = 3000;

export default function OperatorPage() {
  const [data, setData] = useState<AlertsBody | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [updated, setUpdated] = useState<number | null>(null);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const body = await readJson<AlertsBody>(await fetch("/api/fraud/alerts", { cache: "no-store" }), "load alerts");
        if (stop) return;
        setData(body);
        setError(null);
        setUpdated(Date.now());
      } catch (e) {
        if (!stop) setError(e instanceof Error ? e.message : String(e));
      }
      if (!stop) timer = setTimeout(tick, POLL_MS);
    };
    tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, []);

  return (
    <main className="mx-auto max-w-4xl px-4 pb-12 pt-6">
      <header className="mb-6">
        <h1 className="text-2xl font-semibold">Fraud log operator</h1>
        <p className="text-sm text-neutral-600">
          Run by the verifiers, not the bank. Sees only a keyed hash of each slip, the verifier, the time, the result and where a
          location hint came from. No names, no claim values.
        </p>
        <p className="mt-1 text-xs text-neutral-500">{updated ? `Updated ${new Date(updated).toLocaleTimeString()} · refreshes every 3 s` : "Loading…"}</p>
      </header>
      {error && <p className="mb-4 rounded-xl bg-red-50 p-3 text-sm text-red-800">{error}</p>}
      {data && <AlertList data={data} />}
    </main>
  );
}
