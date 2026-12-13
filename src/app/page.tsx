import Link from "next/link";

const screens = [
  { href: "/issuer", label: "Issuer (bank)" },
  { href: "/wallet", label: "Wallet (worker)" },
  { href: "/verify", label: "Verifier (platform / lender)" },
  { href: "/operator", label: "Fraud log operator" },
];

export default function Home() {
  return (
    <main className="mx-auto max-w-xl p-8">
      <h1 className="text-2xl font-semibold">Qrypta</h1>
      <p className="mt-2 text-neutral-600">Quantum-safe reusable KYC wallet for gig workers.</p>
      <ul className="mt-6 space-y-2">
        {screens.map((s) => (
          <li key={s.href}><Link className="underline" href={s.href}>{s.label}</Link></li>
        ))}
      </ul>
    </main>
  );
}
