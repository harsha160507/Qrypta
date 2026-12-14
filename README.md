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
Caddyfile.local     local HTTPS with hybrid X25519MLKEM768 (Caddyfile: same for a real hostname)
deploy/             shared Caddy snippet (plus unused server units)
```

## Run it locally

Qrypta is not hosted anywhere: clone the repo and run it on your own computer, with your own free
Supabase project and your own issuer keys. Step by step (Supabase, keys, HTTPS on the phone via a
Cloudflare tunnel): [docs/setup.md](docs/setup.md).

```
npm install
cp .env.example .env.local     # fill in Supabase, then paste the output of `npm run keys:issuer`
npm run dev                    # http://localhost:3000
npm run tunnel                 # optional: https address for the phone (passkeys, camera)
```

Optional: see the hybrid post-quantum key exchange X25519MLKEM768 by running the app behind Caddy on the
laptop (`Caddyfile.local`, `npm run check:tls -- localhost:8443 --insecure`): [docs/setup.md](docs/setup.md), section 5.
