// PWA: passkey/PIN unlock and encrypted slips (§7.1b), "Scan to share" (§7.2; ShareFlow.tsx),
// and later (phase 7) the upgrade of old slips.
import type { Metadata } from "next";
import RegisterServiceWorker from "./RegisterServiceWorker";
import WalletApp from "./WalletApp";

export const metadata: Metadata = { title: "Qrypta Wallet" };

export default function WalletPage() {
  return (
    <>
      <RegisterServiceWorker />
      <WalletApp />
    </>
  );
}
