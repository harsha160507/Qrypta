# Qrypta

Quantum-safe reusable KYC wallet for gig workers. Full design: [docs/details.md](docs/details.md).

One Next.js (App Router, TypeScript) project holds all screens and the backend.

| Route | Role |
|---|---|
| `/issuer` | Bank: issue, revoke, monthly income refresh |
| `/wallet` | Worker's PWA wallet: unlock, scan, share, upgrade |
| `/verify` | Gig platform / lender: request QR, check seals |
| `/operator` | Fraud log operator dashboard (played by our Supabase DB in the demo) |

## Layout

```
src/app/            pages + API routes (issue, revoke, status-list, reissue, sessions, fraud)
src/app/v/[id]/     verifier session endpoint the wallet talks to
src/lib/crypto/     double seal (Ed25519 + ML-DSA-65), canonical JSON, encoding
src/lib/sd/         salted-hash selective disclosure
src/lib/status-list bitstring revocation list
src/lib/slips/      slip issuance, income record (FY bands)
src/lib/presentation build + verify presentations
src/lib/wallet/     IndexedDB storage, holder keys, passkey unlock
src/lib/fraud/      fingerprint + rules engine
supabase/           SQL schema
scripts/            issuer key generation, stacking demo
Caddyfile           HTTPS with hybrid X25519MLKEM768 (Caddyfile.local: local smoke test)
deploy/             shared Caddy snippet, systemd units, Caddy env example
```

## Setup

Step by step (Supabase, HTTPS on the phone via a Cloudflare tunnel): [docs/setup.md](docs/setup.md).

```
npm install
cp .env.example .env.local     # fill in Supabase + run `npm run keys:issuer`
npm run dev
```

Production demo: `npm run build && npm run start:prod` (127.0.0.1:3000) behind Caddy on an Azure VM (free `*.cloudapp.azure.com` hostname), with the hybrid X25519MLKEM768 key exchange. Runbook: [docs/deploy.md](docs/deploy.md); check with `npm run check:caddy` and `npm run check:tls -- <host>`.
