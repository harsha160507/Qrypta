import "server-only";
// Mock bank statement credits (demo data, fictional) for the income slip (§7.1a).
// Raw amounts live only here: they become the holder's disclosures and are never written
// to Supabase. Ravi's account XXXX4821, April to November 2026. Some credits do NOT count
// as income (self-transfer, loan, refund/reversal, cash deposit) so the income rule
// visibly filters them; June is a low month and July has no income at all.
//
// Counted per month (after the rule): Apr 22,340 · May 18,910 · Jun 3,200 · Jul 0 ·
// Aug 21,500 · Sep 26,800 · Oct 31,250 · Nov 27,450 = 1,51,450 ("1.5L-2L"), 7 months.
import type { Credit, WorkerIncome } from "@/lib/slips/income";

const RAVI_CREDITS: readonly Credit[] = [
  // April 2026
  { date: "2026-04-07", amount: 12_140, kind: "platform_payout", narration: "SWIFTDROP SETTLEMENT WK14 UPI" },
  { date: "2026-04-21", amount: 10_200, kind: "platform_payout", narration: "CITYRIDE PARTNER PAYOUT" },
  { date: "2026-04-25", amount: 5_000, kind: "self_transfer", narration: "IMPS FROM OWN A/C XXXX1093" },
  // May 2026
  { date: "2026-05-05", amount: 9_910, kind: "platform_payout", narration: "SWIFTDROP SETTLEMENT WK18 UPI" },
  { date: "2026-05-19", amount: 9_000, kind: "client_payment", narration: "UPI HOMEFIX JOB 22817" },
  // June 2026: injury, low month
  { date: "2026-06-09", amount: 3_200, kind: "platform_payout", narration: "SWIFTDROP SETTLEMENT WK23 UPI" },
  { date: "2026-06-28", amount: 2_000, kind: "cash", narration: "CASH DEPOSIT BRANCH PUNE-KOTHRUD" },
  // July 2026: no income; a loan disbursal and a refund only
  { date: "2026-07-03", amount: 20_000, kind: "loan", narration: "LOAN DISB QUICKCASH LN88213" },
  { date: "2026-07-15", amount: 1_499, kind: "refund", narration: "REFUND ORDER 4471-PHONE CASE" },
  // August 2026
  { date: "2026-08-04", amount: 11_500, kind: "platform_payout", narration: "SWIFTDROP SETTLEMENT WK31 UPI" },
  { date: "2026-08-20", amount: 10_000, kind: "platform_payout", narration: "CITYRIDE PARTNER PAYOUT" },
  // September 2026
  { date: "2026-09-02", amount: 14_800, kind: "platform_payout", narration: "SWIFTDROP SETTLEMENT WK35 UPI" },
  { date: "2026-09-18", amount: 12_000, kind: "salary", narration: "NEFT SAL CONTRACT METROLOGIX" },
  { date: "2026-09-22", amount: 8_000, kind: "cash", narration: "CASH DEPOSIT ATM PUNE-WAKAD" },
  // October 2026
  { date: "2026-10-06", amount: 16_250, kind: "platform_payout", narration: "SWIFTDROP SETTLEMENT WK40 UPI" },
  { date: "2026-10-20", amount: 15_000, kind: "platform_payout", narration: "CITYRIDE PARTNER PAYOUT FESTIVE" },
  { date: "2026-10-27", amount: 2_000, kind: "refund", narration: "REVERSAL UPI TXN 6650091 FAILED" },
  // November 2026
  { date: "2026-11-03", amount: 13_450, kind: "platform_payout", narration: "SWIFTDROP SETTLEMENT WK44 UPI" },
  { date: "2026-11-17", amount: 14_000, kind: "client_payment", narration: "UPI HOMEFIX JOB 23950" },
  { date: "2026-11-29", amount: 3_000, kind: "self_transfer", narration: "IMPS FROM OWN A/C XXXX1093" },
];

const INCOME: Readonly<Record<string, WorkerIncome>> = {
  ravi: { account: "XXXX4821", credits: RAVI_CREDITS },
};

/** The worker's credits at this bank, or undefined if the bank holds none. */
export function getWorkerIncome(workerId: string): WorkerIncome | undefined {
  return Object.hasOwn(INCOME, workerId) ? INCOME[workerId] : undefined;
}
