// Which facts the wallet sends, from the holder's ticks. Pure, so the approval gate is unit
// tested: exact amounts (needsSecondApproval) are never preselected and never sent unless
// the holder tapped "Approve" for that slip type, whatever is ticked or requested.
import { needsSecondApproval } from "@/lib/slips/income";
import type { ClaimType } from "@/lib/types/slip";
import type { RequestMatch } from "./build";

export type Selection = Partial<Record<ClaimType, string[]>>;
export type Ticks = Record<string, ReadonlySet<string> | undefined>;

/** Preselected: required and optional facts the slip holds, except gated ones. */
export function initialTicks(matches: RequestMatch[]): Record<string, Set<string>> {
  const out: Record<string, Set<string>> = {};
  for (const m of matches) {
    out[m.requested.type] = new Set([...m.facts, ...m.optionalFacts].filter((f) => !needsSecondApproval(f.name)).map((f) => f.name));
  }
  return out;
}

/**
 * The names to disclose per slip type, in request order (required, then optional): ticked,
 * part of the request, and, for gated facts, approved.
 */
export function shareSelection(matches: RequestMatch[], ticks: Ticks, approved: Record<string, boolean>): Selection {
  return Object.fromEntries(
    matches.map((m) => {
      const type = m.requested.type;
      const names = [...m.requested.claims, ...(m.requested.optional ?? [])];
      return [type, names.filter((c) => ticks[type]?.has(c) === true && (!needsSecondApproval(c) || approved[type] === true))];
    }),
  );
}
