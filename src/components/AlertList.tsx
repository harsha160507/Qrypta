"use client";

// Fraud alerts with the rule(s) that fired and the log row that raised each, then the
// newest log rows. Pseudonymous only: shortened fingerprint, verifier, category, time,
// result, city and where it came from. No claim values, names or slip ids exist here.
import type { AlertsBody, AlertView, LogRow } from "@/lib/fraud/handlers";

const time = (ms: number) => new Date(ms).toLocaleTimeString();
const SOURCE: Record<string, string> = { verifier_site: "verifier site", device_gps: "device GPS", ip: "IP" };

function Row({ e }: { e: LogRow | AlertView["event"] }) {
  return (
    <>
      <td className="py-1 pr-3 font-mono">{time(e.timestamp)}</td>
      <td className="py-1 pr-3 font-mono">{e.verifierId}</td>
      <td className="py-1 pr-3">{e.verifierCategory}</td>
      <td className={`py-1 pr-3 font-mono ${e.result === "valid" ? "text-emerald-700" : "text-red-700"}`}>{e.result}</td>
      <td className="py-1 pr-3">{e.geoHint ? `${e.geoHint} (${SOURCE[e.geoSource ?? "ip"]})` : "none"}</td>
    </>
  );
}

const HEAD_CELLS = ["Time", "Verifier", "Category", "Result", "Location (source)"].map((h) => (
  <th key={h} className="pr-3 font-normal">
    {h}
  </th>
));
const HEAD = <tr className="text-left text-neutral-500">{HEAD_CELLS}</tr>;

export default function AlertList({ data }: { data: AlertsBody }) {
  return (
    <div className="space-y-8">
      <section>
        <h2 className="text-lg font-semibold">Alerts (score ≥ {data.threshold})</h2>
        {data.alerts.length === 0 && <p className="mt-2 text-sm text-neutral-500">No alerts yet.</p>}
        <ul className="mt-3 space-y-3">
          {data.alerts.map((a) => (
            <li key={a.id} className={`rounded-2xl border-2 p-4 ${a.severity === "critical" ? "border-red-600 bg-red-50" : "border-amber-500 bg-amber-50"}`}>
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <p className="text-lg font-semibold text-red-900">
                  {a.severity === "critical" ? "CRITICAL" : "Alert"} · score {a.score}
                </p>
                <p className="font-mono text-xs text-neutral-600">
                  slip {a.fingerprint}… · {new Date(a.createdAt).toLocaleString()}
                </p>
              </div>
              <ul className="mt-2 space-y-1 text-sm">
                {a.hits.map((h) => (
                  <li key={h.rule}>
                    <span className="font-semibold">{h.name}</span> <span className="font-mono">+{h.score}</span>: {h.detail}
                  </li>
                ))}
              </ul>
              <p className="mt-3 text-xs font-medium text-neutral-600">Log row that raised it:</p>
              <table className="mt-1 w-full text-xs">
                <thead>{HEAD}</thead>
                <tbody>
                  <tr>
                    <Row e={a.event} />
                  </tr>
                </tbody>
              </table>
            </li>
          ))}
        </ul>
      </section>

      <section>
        <h2 className="text-lg font-semibold">Recent log rows</h2>
        <p className="text-xs text-neutral-500">Each row: a keyed hash of the slip id (first characters shown), verifier, time, result, location source. Nothing else is stored.</p>
        {data.events.length === 0 ? (
          <p className="mt-2 text-sm text-neutral-500">No verifications logged yet.</p>
        ) : (
          <div className="mt-2 overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-neutral-500">
                  <th className="pr-3 font-normal">Fingerprint</th>
                  {HEAD_CELLS}
                </tr>
              </thead>
              <tbody>
                {data.events.map((e) => (
                  <tr key={e.id ?? `${e.fingerprint}-${e.timestamp}-${e.verifierId}`} className="border-t border-neutral-200">
                    <td className="py-1 pr-3 font-mono">{e.fingerprint}…</td>
                    <Row e={e} />
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
