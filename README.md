# Qrypta

Quantum-safe reusable KYC wallet for gig workers. Full design: [docs/details.md](docs/details.md).

One Next.js (App Router, TypeScript) project holds all screens and the backend.

| Route | Role |
|---|---|
| `/issuer` | Bank: issue, revoke, monthly income refresh |
| `/wallet` | Worker's PWA wallet: unlock, scan, share, upgrade |
| `/verify` | Gig platform / lender: request QR, check seals |
| `/operator` | Fraud log operator dashboard (played by our Supabase DB in the demo) |

## Who plays whom in this demo

- **The Supabase database plays the neutral fraud-log operator.** In the design that operator is a body run
  jointly by the verifiers (gig platforms and lenders), **never the issuer**. It holds only pseudonymous rows: a
  keyed slip fingerprint, verifier, time, result, a city hint and its source, a VPN flag and the score; no name,
  no claim values. The same Supabase project also stores the bank's tables (slips, status list, upgrade nonces):
  in a real deployment the fraud log would be a separate database run by the verifiers.
- **One process plays the issuer and every verifier.** It holds both the issuer's signing keys and
  `FRAUD_FINGERPRINT_KEY` (the verifiers' key). The code keeps them apart (no issuer module imports fraud code);
  the deployment does not.
- External fraud-log members (`POST /api/fraud/events`) all share one token and can claim any verifier name
  (demo limitation).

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
src/lib/demo/       demo reset (database back to the demo starting state)
scripts/            issuer keys, stacking demo, demo reset, TLS checks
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

## Demo

The 5-minute demo script, pre-demo checklist, timing sheet and fallbacks: [docs/demo.md](docs/demo.md).

```
npm run demo:reset -- <tunnel url>          # dry run: what would be deleted, and the wallet reset link
npm run demo:reset -- <tunnel url> --yes    # empty slips, nonces and fraud log; clear status list "1"
npm run demo:stacking                       # one slip at 15 mock lenders: loan-stacking alert on /operator
```

`demo:reset` cannot touch the phone: open the `/wallet?reset=demo` link it prints (also as a QR) and tap
**Delete wallet**. Then restart the server.
