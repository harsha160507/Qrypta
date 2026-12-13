"use client";

// Month-by-month income for a lender, from the disclosed facts of an IncomeRecordFY slip.
// Each month's band is drawn as a range (low to high), because a band is all the lender
// knows; when the holder approved exact amounts, a dark tick marks the amount. Months after
// coversThrough are "not yet"; covered months whose band was not shared say so.
import { fyMonths, parseMonthClaim, undisclosedMonths } from "@/lib/slips/income";

const CAP = 60_000; // top of the axis; "50k+" draws to here
const GRID = [0, 10_000, 20_000, 30_000, 40_000, 50_000, 60_000];
const H = 160; // plot height, px

/** "20k-25k" -> [20000, 25000]; "50k+" -> [50000, CAP]. */
function bandRange(band: unknown): [number, number] | null {
  if (typeof band !== "string") return null;
  if (band === "50k+") return [50_000, CAP];
  const m = /^(\d+)k-(\d+)k$/.exec(band);
  return m ? [Number(m[1]) * 1000, Number(m[2]) * 1000] : null;
}

const monthLabel = (m: string) => new Date(`${m}-01T00:00:00Z`).toLocaleString("en-IN", { month: "short", timeZone: "UTC" });
const rupees = (n: number) => `₹${n.toLocaleString("en-IN")}`;
const y = (v: number) => (Math.min(v, CAP) / CAP) * H;

export default function IncomeChart({ facts }: { facts: Record<string, unknown> }) {
  const fy = typeof facts.fy === "string" ? facts.fy : null;
  let months: string[] = [];
  try {
    months = fy ? fyMonths(fy) : [];
  } catch {
    months = [];
  }
  if (months.length === 0) return null;
  const covers = typeof facts.coversThrough === "string" ? facts.coversThrough : null;
  const bands = new Map<string, unknown>();
  const amounts = new Map<string, number>();
  for (const [name, value] of Object.entries(facts)) {
    const p = parseMonthClaim(name);
    if (!p) continue;
    if (p.part === "band") bands.set(p.month, value);
    else if (typeof value === "number") amounts.set(p.month, value);
  }
  const anyAmount = amounts.size > 0;
  const gaps = undisclosedMonths(facts) ?? [];

  return (
    <figure className="rounded-xl border border-neutral-200 bg-white p-4">
      <figcaption className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="font-medium">Monthly income, FY {fy}</span>
        <span className="text-xs text-neutral-500">
          {covers ? `covers through ${covers}` : ""}
          {typeof facts.fyToDate_band === "string" ? ` · year to date ${facts.fyToDate_band}` : ""}
          {typeof facts.monthsWithIncome === "number" ? ` · ${facts.monthsWithIncome} months with income` : ""}
        </span>
      </figcaption>

      {gaps.length > 0 && (
        <p role="alert" className="mt-2 rounded-lg border border-amber-400 bg-amber-50 p-2 text-sm font-medium text-amber-900">
          ⚠ Incomplete: {gaps.length} covered month{gaps.length === 1 ? "" : "s"} not shared ({gaps.join(", ")}). Do not read the gaps as zero income.
        </p>
      )}

      <div className="mt-3 flex gap-2">
        {/* y axis */}
        <div className="relative w-9 shrink-0 text-right text-[10px] text-neutral-400" style={{ height: H }}>
          {GRID.map((g) => (
            <span key={g} className="absolute right-0 translate-y-1/2 leading-none" style={{ bottom: y(g) }}>
              {g === 0 ? "0" : `${g / 1000}k`}
            </span>
          ))}
        </div>
        <div className="relative flex-1">
          {/* recessive grid */}
          <div className="pointer-events-none absolute inset-x-0 top-0" style={{ height: H }}>
            {GRID.map((g) => (
              <div key={g} className={`absolute inset-x-0 border-t ${g === 0 ? "border-neutral-300" : "border-neutral-100"}`} style={{ bottom: y(g) }} />
            ))}
          </div>
          <div className="relative grid grid-cols-12 gap-[2px]">
            {months.map((m) => {
              const future = covers !== null && m > covers;
              const range = bandRange(bands.get(m));
              const amount = amounts.get(m);
              const title = future
                ? `${m}: not covered yet`
                : range
                  ? `${m}: band ${String(bands.get(m))}${amount !== undefined ? `, exact ${rupees(amount)}` : ""}`
                  : `${m}: not shared`;
              return (
                <div key={m} className="flex flex-col items-center" title={title}>
                  <div className="relative w-full" style={{ height: H }}>
                    {range && (
                      <div
                        className="absolute inset-x-[18%] rounded-[4px] bg-sky-600/30 ring-1 ring-inset ring-sky-700/40"
                        style={{ bottom: y(range[0]), height: Math.max(3, y(range[1]) - y(range[0])) }}
                      />
                    )}
                    {range && range[0] === 0 && (
                      <span className="absolute inset-x-0 text-center text-[10px] text-neutral-500" style={{ bottom: y(range[1]) + 2 }}>
                        {String(bands.get(m))}
                      </span>
                    )}
                    {amount !== undefined && (
                      <>
                        <div className="absolute inset-x-[8%] h-[2px] bg-neutral-900" style={{ bottom: y(amount) }} />
                        <span className="absolute inset-x-0 text-center text-[9px] font-medium text-neutral-800" style={{ bottom: y(Math.max(amount, range?.[1] ?? 0)) + 3 }}>
                          {(amount / 1000).toFixed(1)}k
                        </span>
                      </>
                    )}
                    {!range && (
                      <span className="absolute inset-x-0 bottom-1 text-center text-[9px] text-neutral-400">{future ? "–" : "n/s"}</span>
                    )}
                  </div>
                  <span className={`mt-1 text-[10px] ${future ? "text-neutral-300" : "text-neutral-600"}`}>{monthLabel(m)}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
      <p className="mt-2 text-xs text-neutral-500">
        Shaded bar = income band (sealed by the bank).{" "}
        {anyAmount ? "Black tick = exact amount, shared on the worker's approval." : "Exact amounts were not shared."} n/s = not shared; – = month not covered yet.
      </p>
    </figure>
  );
}
