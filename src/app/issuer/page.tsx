// Bank issues slips, revokes, runs monthly income refresh (§7.1, §7.6).
// Issuance (KYC slips) and revocation here; income slips are issued and refreshed from the
// wallet. The worker list comes from the server-side mock KYC records (names only; claim
// values stay on the server until issued).
import Link from "next/link";
import { listWorkers } from "@/lib/issuer/mock-workers";
import IssueForm from "./IssueForm";

export default function IssuerPage() {
  return (
    <main className="mx-auto max-w-3xl p-6 sm:p-8">
      <Link href="/" className="text-sm text-neutral-500 hover:underline">&larr; Qrypta</Link>
      <h1 className="mt-2 text-2xl font-semibold">Issuer portal</h1>
      <p className="mt-1 text-neutral-600">
        The bank has completed KYC once. Pick a worker and the facts to issue: each becomes a slip with a double seal
        (Ed25519 + ML-DSA-65), bound to the holder&apos;s wallet keys. Revoke any of the worker&apos;s slips below.
      </p>
      <IssueForm workers={listWorkers()} />
    </main>
  );
}
