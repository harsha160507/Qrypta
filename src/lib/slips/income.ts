// Income record on the financial-year calendar (§7.1a). Pure: shared by the issuer
// (claims from bank transactions), the wallet (bands by default, amounts on approval)
// and the verifier's IncomeChart.
//
// Months are "YYYY-MM" strings. "Now" is read on the bank's calendar, India Standard Time
// (UTC+5:30, no DST), so the month boundary does not depend on the server's timezone.


/** ₹5k bands up to ₹25k, then 25k-35k, 35k-50k, 50k+. */
export function incomeBand(amount: number): string {
  if (amount >= 50_000) return "50k+";
  if (amount >= 35_000) return "35k-50k";
  if (amount >= 25_000) return "25k-35k";
  const lo = Math.floor(amount / 5_000) * 5;
  return `${lo}k-${lo + 5}k`;
}

const rupeesLabel = (r: number) => (r === 0 ? "0" : r < 100_000 ? `${r / 1000}k` : `${r / 100_000}L`);

/** Financial-year-to-date band: ₹50k wide up to ₹5 lakh, then "5L+" (e.g. 1,51,450 -> "1.5L-2L"). */
export function fyToDateBand(total: number): string {
  if (total >= 500_000) return "5L+";
  const lo = Math.floor(Math.max(0, total) / 50_000) * 50_000;
  return `${rupeesLabel(lo)}-${rupeesLabel(lo + 50_000)}`;
}

export interface MonthlyIncome { month: string; amount: number } // month = "YYYY-MM", amount in whole rupees

/** Credits excluded from income: self-transfers, loan disbursals, refunds/reversals, cash deposits. */
export type CreditKind = "platform_payout" | "salary" | "client_payment" | "self_transfer" | "loan" | "refund" | "cash";
export const COUNTS_AS_INCOME: ReadonlySet<CreditKind> = new Set(["platform_payout", "salary", "client_payment"]);

/** One credit on the worker's account (mock bank data lives in issuer/mock-transactions.ts). */
export interface Credit {
  date: string; // "YYYY-MM-DD"
  amount: number; // whole rupees, > 0
  kind: CreditKind;
  narration: string;
}

/** What the bank knows about a worker's income: the masked account and its credits. */
export interface WorkerIncome {
  account: string;
  credits: readonly Credit[];
}

// ---------------------------------------------------------------------------
// Months

export const MONTH_RE = /^(\d{4})-(0[1-9]|1[0-2])$/;
const FY_RE = /^(\d{4})-(\d{2})$/;
const IST_OFFSET_MS = 330 * 60_000;

export function isMonth(v: unknown): v is string {
  return typeof v === "string" && MONTH_RE.test(v);
}

function parseMonth(m: string): { y: number; mo: number } {
  const r = MONTH_RE.exec(m);
  if (!r) throw new Error(`not a month: ${String(m).slice(0, 20)}`);
  return { y: Number(r[1]), mo: Number(r[2]) };
}

const fmtMonth = (y: number, mo: number) => `${y}-${String(mo).padStart(2, "0")}`;

/** "2026-11" + 1 -> "2026-12"; + 2 -> "2027-01". */
export function addMonths(m: string, n: number): string {
  const { y, mo } = parseMonth(m);
  const idx = y * 12 + (mo - 1) + n;
  return fmtMonth(Math.floor(idx / 12), (idx % 12) + 1);
}

/** FY label for a moment (IST calendar), e.g. 13 Dec 2026 -> "2026-27". */
export function financialYear(d: Date): string {
  return fyOfMonth(currentMonth(d));
}

/** Current calendar month in IST. */
export function currentMonth(now: Date): string {
  const d = new Date(now.getTime() + IST_OFFSET_MS);
  return fmtMonth(d.getUTCFullYear(), d.getUTCMonth() + 1);
}

/** The last month that has fully ended (IST): on 13 Dec 2026 that is "2026-11". */
export function lastCompletedMonth(now: Date): string {
  return addMonths(currentMonth(now), -1);
}

/** FY of a month: "2026-04".."2027-03" -> "2026-27". */
export function fyOfMonth(m: string): string {
  const { y, mo } = parseMonth(m);
  const start = mo >= 4 ? y : y - 1;
  return `${start}-${String((start + 1) % 100).padStart(2, "0")}`;
}

/** The twelve months of an FY, April first. */
export function fyMonths(fy: string): string[] {
  const r = FY_RE.exec(fy);
  if (!r || (Number(r[1]) + 1) % 100 !== Number(r[2])) throw new Error(`not a financial year: ${String(fy).slice(0, 20)}`);
  return Array.from({ length: 12 }, (_, i) => addMonths(`${r[1]}-04`, i));
}

/** Seconds since epoch of the last second of the month after `now`'s month (IST): the income slip's `exp`. */
export function endOfNextMonth(now: Date): number {
  const { y, mo } = parseMonth(addMonths(currentMonth(now), 2)); // first day of the month after next
  return Math.floor((Date.UTC(y, mo - 1, 1) - IST_OFFSET_MS) / 1000) - 1;
}

// ---------------------------------------------------------------------------
// Claim names

export const monthBandClaim = (m: string) => `month_${m}_band`;
export const monthAmountClaim = (m: string) => `month_${m}_amount`;
const MONTH_CLAIM_RE = /^month_(\d{4}-(?:0[1-9]|1[0-2]))_(band|amount)$/;

/** "month_2026-04_amount" -> {month: "2026-04", part: "amount"}; other names -> null. */
export function parseMonthClaim(name: string): { month: string; part: "band" | "amount" } | null {
  const r = MONTH_CLAIM_RE.exec(name);
  return r ? { month: r[1], part: r[2] as "band" | "amount" } : null;
}

/**
 * Facts the wallet never preselects: exact monthly amounts. The holder must approve them
 * with a second, separate tap. Wallet-side policy: a verifier cannot switch it off.
 */
export function needsSecondApproval(name: string): boolean {
  return parseMonthClaim(name)?.part === "amount";
}

/** Every disclosure name an income slip for `fy` can hold (lender requests use these). */
export function incomeClaimNames(fy: string): { base: string[]; bands: string[]; amounts: string[] } {
  const months = fyMonths(fy);
  return {
    base: ["fy", "coversThrough", "account", "fyToDate_band", "monthsWithIncome"],
    bands: months.map(monthBandClaim),
    amounts: months.map(monthAmountClaim),
  };
}

// ---------------------------------------------------------------------------
// Income rule and claims

/**
 * Apply the income rule: only COUNTS_AS_INCOME credits count; self-transfers, loans,
 * refunds/reversals and cash deposits are dropped. One entry per month from April of
 * `coversThrough`'s FY through `coversThrough`, zero where nothing counted.
 */
export function monthlyIncome(credits: readonly Credit[], coversThrough: string): MonthlyIncome[] {
  const fy = fyOfMonth(coversThrough);
  const months = fyMonths(fy).filter((m) => m <= coversThrough);
  const totals = new Map(months.map((m) => [m, 0]));
  for (const c of credits) {
    if (!COUNTS_AS_INCOME.has(c.kind)) continue;
    const m = c.date.slice(0, 7);
    if (totals.has(m)) totals.set(m, totals.get(m)! + c.amount);
  }
  return months.map((month) => ({ month, amount: totals.get(month)! }));
}

export interface IncomeClaimsInput {
  fy: string;
  coversThrough: string;
  /** Masked account, e.g. "XXXX4821". */
  account: string;
  /** Exactly one entry per month from April of `fy` through `coversThrough`. */
  months: MonthlyIncome[];
}

/**
 * Claims of an IncomeRecordFY slip. Each becomes its own salted disclosure, so a month's
 * band and its exact amount are SEPARATE facts: the wallet can share one without the other.
 */
export function buildIncomeClaims(a: IncomeClaimsInput): Record<string, unknown> {
  const expected = fyMonths(a.fy).filter((m) => m <= a.coversThrough);
  if (!isMonth(a.coversThrough) || fyOfMonth(a.coversThrough) !== a.fy) throw new Error("coversThrough must be a month inside fy");
  if (typeof a.account !== "string" || !/^X+\d{4}$/.test(a.account)) throw new Error("account must be masked, e.g. XXXX4821");
  if (a.months.length !== expected.length || a.months.some((m, i) => m.month !== expected[i])) {
    throw new Error(`months must be exactly ${expected[0]}..${a.coversThrough}, in order`);
  }
  for (const m of a.months) {
    if (!Number.isSafeInteger(m.amount) || m.amount < 0) throw new Error("amounts must be whole rupees >= 0");
  }
  const claims: Record<string, unknown> = { fy: a.fy, coversThrough: a.coversThrough, account: a.account };
  let total = 0;
  for (const m of a.months) {
    claims[monthBandClaim(m.month)] = incomeBand(m.amount);
    claims[monthAmountClaim(m.month)] = m.amount;
    total += m.amount;
  }
  claims.fyToDate_band = fyToDateBand(total);
  claims.monthsWithIncome = a.months.filter((m) => m.amount > 0).length;
  return claims;
}

// ---------------------------------------------------------------------------
// Issuer side: which month a slip may cover, and the slip request

/**
 * Range rule for an income slip's coversThrough: never after the last completed month, and
 * in the same FY as it (a slip for an earlier month of that FY is the demo starting point
 * for a refresh). Returns an error message or null.
 */
export function coversThroughError(coversThrough: string, now: Date): string | null {
  if (!isMonth(coversThrough)) return "coversThrough must be a month, YYYY-MM";
  const last = lastCompletedMonth(now);
  if (coversThrough > last) return `coversThrough cannot be after the last completed month (${last})`;
  const fy = fyOfMonth(last);
  if (fyOfMonth(coversThrough) !== fy) return `coversThrough must be in FY ${fy} (${fyMonths(fy)[0]} or later)`;
  return null;
}

/** Claims and validity of an IncomeRecordFY slip covering April..coversThrough; `exp` = end of next month. */
export function incomeSlipRequest(
  income: WorkerIncome,
  coversThrough: string,
  now: Date,
): { type: "IncomeRecordFY"; claims: Record<string, unknown>; ttlSeconds: number; coversThrough: string } {
  const claims = buildIncomeClaims({
    fy: fyOfMonth(coversThrough),
    coversThrough,
    account: income.account,
    months: monthlyIncome(income.credits, coversThrough),
  });
  const iat = Math.floor(now.getTime() / 1000);
  return { type: "IncomeRecordFY", claims, ttlSeconds: endOfNextMonth(now) - iat, coversThrough };
}

/**
 * Verifier side: covered months (April..coversThrough of `fy`) whose band was not disclosed.
 * Month bands are optional facts, so a valid presentation can leave gaps; the lender view
 * must say so rather than show a short record as complete. Null if fy/coversThrough are unusable.
 */
export function undisclosedMonths(facts: Record<string, unknown>): string[] | null {
  const { fy, coversThrough } = facts;
  if (typeof fy !== "string" || !isMonth(coversThrough)) return null;
  let months: string[];
  try {
    months = fyMonths(fy);
  } catch {
    return null;
  }
  return months.filter((m) => m <= coversThrough && !(monthBandClaim(m) in facts));
}
