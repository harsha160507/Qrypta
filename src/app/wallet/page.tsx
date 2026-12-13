// PWA: passkey/PIN unlock and encrypted slips (§7.1b). Phase 4 adds QR scan and sharing,
// phase 7 the upgrade of old slips.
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
