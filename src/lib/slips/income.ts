// Income record on the financial-year calendar (§7.1a).

/** FY label for a date, e.g. 13 Dec 2026 -> "2026-27". */
export function financialYear(d: Date): string {
  const y = d.getMonth() >= 3 ? d.getFullYear() : d.getFullYear() - 1;
  return `${y}-${String((y + 1) % 100).padStart(2, "0")}`;
}

/** ₹5k bands up to ₹25k, then 25k-35k, 35k-50k, 50k+. */
export function incomeBand(amount: number): string {
  if (amount >= 50_000) return "50k+";
  if (amount >= 35_000) return "35k-50k";
  if (amount >= 25_000) return "25k-35k";
  const lo = Math.floor(amount / 5_000) * 5;
  return `${lo}k-${lo + 5}k`;
}

export interface MonthlyIncome { month: string; amount: number } // month = "YYYY-MM"

/** Credits excluded from income: self-transfers, loan disbursals, refunds/reversals, cash deposits. */
export type CreditKind = "platform_payout" | "salary" | "client_payment" | "self_transfer" | "loan" | "refund" | "cash";
export const COUNTS_AS_INCOME: ReadonlySet<CreditKind> = new Set(["platform_payout", "salary", "client_payment"]);

export function buildIncomeClaims(_fy: string, _months: MonthlyIncome[]): Record<string, unknown> {
  throw new Error("TODO: month_<m>_band, month_<m>_amount, fyToDate_band, monthsWithIncome");
}
