// REISSUE_CLASSICAL_CUTOFF (§7.7): the end of the migration window. Until then the bank
// accepts upgrade requests that rest on classical crypto (a legacy one-seal slip, or one bound
// to an Ed25519-only holder key). From the cutoff on it refuses them; late upgraders use bank
// login instead (still no new KYC). Pure: env and clock are passed in.

/** "YYYY-MM-DD" (classical accepted through the whole day, UTC) or a full ISO instant with a zone. */
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;

/**
 * The instant from which classical upgrades are refused, or null if the variable is unset or
 * not a date. Null means refused (fail closed): an unknown window is treated as closed.
 */
export function classicalCutoff(env: Record<string, string | undefined>): Date | null {
  const raw = env.REISSUE_CLASSICAL_CUTOFF?.trim();
  if (!raw) return null;
  if (DATE_ONLY.test(raw)) {
    const start = Date.parse(`${raw}T00:00:00Z`);
    if (Number.isNaN(start) || new Date(start).toISOString().slice(0, 10) !== raw) return null; // e.g. 2027-02-31
    return new Date(start + 24 * 3600 * 1000);
  }
  // A full instant must name its zone (Z or ±hh:mm): a zone-less time would follow the server's clock zone.
  if (!/^\d{4}-\d{2}-\d{2}T[^Z+-]*(?:Z|[+-]\d{2}:\d{2})$/.test(raw)) return null;
  const t = Date.parse(raw);
  return Number.isNaN(t) ? null : new Date(t);
}

/** True while classical-only upgrade requests may still be accepted. */
export function classicalWindowOpen(cutoff: Date | null, now: Date): boolean {
  return cutoff !== null && now.getTime() < cutoff.getTime();
}
