<p align="center">
  <img src="docs/images/hero.png" alt="Qrypta: the wallet sharing two facts, the verifier's green result and a critical loan-stacking alert" width="100%">
</p>

<p align="center">
  <img alt="Next.js 16" src="https://img.shields.io/badge/Next.js-16-111111?logo=nextdotjs">
  <img alt="TypeScript 7" src="https://img.shields.io/badge/TypeScript-7-3178c6?logo=typescript&logoColor=white">
  <img alt="Signatures: Ed25519 and ML-DSA-65" src="https://img.shields.io/badge/signatures-Ed25519%20%2B%20ML--DSA--65-059669">
  <img alt="Key exchange: X25519MLKEM768" src="https://img.shields.io/badge/TLS-X25519MLKEM768-059669">
  <img alt="651 tests" src="https://img.shields.io/badge/tests-651-059669">
</p>

<p align="center">
  <a href="#see-it-work">See it work</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#the-fraud-layer">Fraud layer</a> ·
  <a href="#security-and-privacy">Security</a> ·
  <a href="#run-it-locally">Run it</a> ·
  <a href="#limits">Limits</a>
</p>

**Qrypta is a quantum-safe, reusable KYC wallet for gig workers.** A bank checks a worker once and issues small signed
"slips", one per topic: over 18, licence valid, income this year. The worker keeps them on their phone and shares only the
facts a platform asks for. Every slip carries two signatures, one classical and one post-quantum, and a shared fraud log
spots a slip that is being misused.

It is a working prototype built for a hackathon (track: FinTech, Fraud & Financial Security). The bank, the platforms and
the worker, Ravi, are fictional.

## The problem

| Today | With Qrypta |
|---|---|
| Every platform repeats KYC from scratch | KYC once at the bank, then reuse the slips anywhere |
| "Are you over 18?" is answered with a full Aadhaar copy | The platform receives `ageOver18: true` and nothing more about age |
| Screenshots and PDFs are easy to edit | Change one byte and both signatures fail |
| Classical signatures could be forged by a future quantum computer | A second, post-quantum signature (ML-DSA-65) must also verify |
| One stolen identity can be shown to 15 loan apps in an evening, unnoticed | The 15th lender sees a critical alert on the spot |

**What is new here:**

1. **Fraud scoring on how slips are used.** Most identity wallets stop at "the signature is valid". Qrypta also scores the
   pattern of use across verifiers, without names and without telling the bank.
2. **Moving to post-quantum signatures without fresh KYC.** Slips signed the old way are re-sealed in one tap, with no documents.

## See it work

All screenshots are from the running app, with demo data.

### 1. Share two facts, not your whole identity

The delivery app shows a QR code. The wallet lists exactly what is being asked for, and nothing else can be selected.

<table>
  <tr>
    <td width="34%" align="center"><img src="docs/images/wallet-share-facts.png" alt="Wallet asking the worker to share ageOver18 and licenceValid with SwiftDrop"></td>
    <td width="66%" align="center"><img src="docs/images/verify-valid.png" alt="Verifier screen: Verified, five checks passed, only two facts received"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Wallet:</b> three other licence facts stay on the phone</sub></td>
    <td align="center"><sub><b>Verifier:</b> five checks pass, two facts received</sub></td>
  </tr>
</table>

### 2. Prove income without handing over bank statements

The bank seals a month-by-month income record for the financial year. A lender sees **bands** by default. Exact amounts need
a separate approval from the worker.

<table>
  <tr>
    <td width="34%" align="center"><img src="docs/images/wallet-income-approval.png" alt="Wallet sharing monthly income bands, with a separate button to approve exact amounts"></td>
    <td width="66%" align="center"><img src="docs/images/verify-income.png" alt="Lender view: bar chart of monthly income bands from April to November"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Wallet:</b> exact amounts stay hidden until approved</sub></td>
    <td align="center"><sub><b>Lender:</b> income bands, April to November</sub></td>
  </tr>
</table>

### 3. Catch a stolen identity

One slip is shown to 15 lending apps within a minute. Each signature is valid, but the pattern is not. The operator sees a
keyed fingerprint of the slip, never a name.

<p align="center"><img src="docs/images/operator-alert.png" alt="Operator dashboard: critical alert, score 100, loan stacking at 15 lenders" width="760"></p>

### 4. Upgrade old slips without new KYC

Last year's slip has one classical signature. The old key signs over the wallet's new keys, and the bank re-seals the same
facts with both signatures and revokes the old slip. If someone swaps in different keys on the way, the bank refuses.

<p align="center"><img src="docs/images/upgrade.png" alt="Age over 18 slip before the upgrade with one seal, and after it with two seals" width="860"></p>

### 5. Tampered and revoked slips fail

<table>
  <tr>
    <td width="50%" align="center"><img src="docs/images/issuer-tamper.png" alt="Tamper test: removing either seal or changing one byte is rejected"></td>
    <td width="50%" align="center"><img src="docs/images/verify-revoked.png" alt="Verifier rejecting a revoked slip with a critical fraud alert"></td>
  </tr>
  <tr>
    <td align="center"><sub>Change one byte or drop either seal: rejected</sub></td>
    <td align="center"><sub>Show a revoked slip: rejected, and an alert is raised</sub></td>
  </tr>
</table>

## How it works

```mermaid
flowchart LR
    B["<b>Bank</b> (issuer)<br/>/issuer"]
    W["<b>Worker's phone</b> (holder)<br/>/wallet"]
    V["<b>Platform or lender</b> (verifier)<br/>/verify"]
    F["<b>Fraud log</b> (run by verifiers)<br/>/operator"]

    B -- "double-sealed slips" --> W
    W -- "only the facts asked for" --> V
    B -. "public revocation list" .-> V
    V -- "keyed fingerprint + result" --> F
    F -- "fraud score" --> V
```

There is no arrow from the verifier back to the bank, on purpose. Verifiers download the whole revocation list, so the bank
does not learn where a slip is used.

### What is in a slip

| Part | What it does |
|---|---|
| **Salted hashes of each fact** | The signatures cover hashes, so one fact can be revealed while the rest stay hidden |
| **Two issuer signatures** | Ed25519 **and** ML-DSA-65 (NIST FIPS 204). Both must verify |
| **Holder's public keys** | Also a hybrid pair. Only the wallet that holds both private keys can present the slip |
| **Status index** | The slip's bit in the revocation list |
| **Issue and expiry dates** | Income slips are refreshed monthly, and each refresh revokes the previous version |

### Sharing a slip

```mermaid
sequenceDiagram
    participant V as Verifier
    participant W as Wallet
    participant F as Fraud log
    V->>V: Create a session with a one-time nonce
    V-->>W: QR code holding only a short link
    W->>V: Fetch the request
    Note over W: The worker reviews the facts and taps Share
    W->>V: Slips, chosen facts, proof signed by both holder keys
    Note over V: 1. Both issuer seals<br/>2. Facts match the sealed hashes<br/>3. Not expired<br/>4. Holder proof for this session<br/>5. Not revoked
    V->>F: Slip fingerprint, verifier, result, time
    F-->>V: Fraud score
    V-->>W: Accepted or refused
```

**Why is the slip not in the QR code?** Post-quantum signatures are large: 3,309 bytes each, against 64 for Ed25519. The
two-slip share above measures 19.8 KB, about 6.7 times what the largest QR code can hold (2,953 bytes).

### Quantum-safe at each step

| Step | Protection |
|---|---|
| Bank signs a slip | Ed25519 + ML-DSA-65 |
| Worker proves the slip is theirs | Ed25519 + ML-DSA-65 |
| Data in transit | TLS 1.3 with the hybrid X25519MLKEM768 key exchange, [when run behind Caddy](docs/setup.md) |
| Slips stored on the phone | AES-256-GCM, unlocked by fingerprint (passkey PRF) or PIN |

## The fraud layer

Each check adds one pseudonymous row to a log shared by the verifiers. Readable rules score it, and **70 or more raises an
alert** for both the verifier and the operator.

| Rule | Fires when | Score |
|---|---|---|
| **Loan stacking** | The same slip is seen at 5 or more lenders in 60 minutes (15 or more is critical) | +40 / +80 |
| **Revoked replay** | A revoked slip is presented again | +100 |
| **Failed-seal probing** | Verification fails repeatedly for one slip | +30 |
| **Impossible travel** | Two cities over 300 km apart within 30 minutes | +10 to +30 |
| **Fresh-slip burst** | 3 or more verifiers within 10 minutes of issue | +20 |
| **Network masking** | A VPN or proxy is reported | +15 |

Location carries little weight because it is easy to fake. The strongest rules do not use it.

**What a row holds:** a keyed hash of the slip id, the verifier and its category, the time, the result, the score, a VPN flag
and a city hint with its source. **What it never holds:** names, Aadhaar digits, income or any other claim value. A cleanup
script deletes rows older than 30 days.

## Security and privacy

- **No identity data in the database.** It stores slip ids, public keys, status and dates, never names or claim values. A
  verifier's result page keeps the facts it received in memory for five minutes. Aadhaar is masked to the last four digits.
- **Both signatures, always.** Dropping or corrupting either seal fails verification.
- **Single-use requests.** Each request has its own nonce and expires after five minutes, so a captured share cannot be replayed.
- **Encrypted wallet.** The Ed25519 key is a non-extractable browser key. The ML-DSA-65 key and the slips are encrypted at rest.
- **Fails closed.** If the revocation list cannot be read, the slip is refused.
- **Locked-down database.** Row level security is on for every table with no public policies, so the browser key can read nothing.

## Run it locally

Qrypta is not hosted. You run it with your own free Supabase project and your own keys. You need Node.js 22.12 or newer
(24 LTS recommended).

```bash
git clone https://github.com/harsha160507/Qrypta.git
cd Qrypta
npm install
cp .env.example .env.local
npm run keys:issuer     # prints three keys: paste them into .env.local
```

Then run the three files in [`supabase/migrations/`](supabase/migrations) in the Supabase SQL editor, in order, and fill in
the rest of `.env.local`. **[docs/setup.md](docs/setup.md) covers every value step by step.**

```bash
npm run dev             # http://localhost:3000
npm run tunnel          # optional: https address, needed for the camera and passkeys on a phone
```

### Try it in two minutes

1. Open `/wallet`, set a PIN and tap **Demo: add last year's classical-only slips**.
2. Tap **Upgrade 2 slips**. Both come back with two seals.
3. Open `/verify` in another tab and create a request. Use **Same device? Open in wallet**, unlock with your PIN
   and tap **Share**.
4. Run `npm run demo:stacking`, then watch `/operator` turn red. It asks for the `OPERATOR_TOKEN` you set.

The demo bank login (`ravi` / `pune-gig-2026`) is prefilled. For the full five-minute presentation, see
[docs/demo.md](docs/demo.md).

### Commands

| Command | What it does |
|---|---|
| `npm test` | Runs the test suite (651 tests) |
| `npm run build` then `npm start` | Production build, needed to install the wallet as an app |
| `npm run demo:stacking` | Shows one slip to 15 mock lenders |
| `npm run demo:reset` | Previews a reset to the demo start. `npm run demo:reset -- --yes` **deletes** the slips and fraud log |
| `npm run fraud:cleanup` | Deletes fraud log rows older than 30 days |
| `npm run check:tls -- localhost:8443 --insecure` | Checks for the post-quantum key exchange behind local Caddy |

## Built with

| Area | Choice |
|---|---|
| App and API | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS 4 |
| Cryptography | `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, WebCrypto |
| Selective disclosure | Salted hashes in the style of SD-JWT, written for this project |
| Wallet | Installable PWA, IndexedDB, WebAuthn passkeys with the PRF extension |
| Database | Supabase (Postgres) |
| Transport | Caddy for post-quantum TLS, Cloudflare tunnel for phone testing |

<details>
<summary><b>Project layout</b></summary>

```
src/app/                 screens (issuer, wallet, verify, operator) and API routes
src/app/v/[sessionId]/   the endpoint the wallet and verifier talk through
src/lib/crypto/          double seal, canonical JSON, encoding
src/lib/sd/              salted-hash selective disclosure
src/lib/slips/           issuing, checking and refreshing slips
src/lib/presentation/    building and verifying a share
src/lib/status-list/     revocation list
src/lib/reissue/         upgrade without KYC
src/lib/fraud/           fingerprints, rules, log
src/lib/wallet/          key storage, encryption, passkey unlock
supabase/migrations/     database schema
scripts/                 key generation, demo and TLS check scripts
tests/                   Vitest suite
```

</details>

## Limits

This is a prototype, not a production identity system. It has not had an independent security audit.

- **One process plays every role.** The bank and the verifiers run in the same app and hold their keys side by side. The code
  keeps them apart, but a real deployment would use separate servers.
- **Supabase plays the neutral fraud-log operator.** In the design, that is a body run jointly by the verifiers and never by
  the bank. Here the same database also holds the bank's tables.
- **Outside fraud-log members share one token**, so a member could report under another verifier's name.
- **The bank, its login, the transactions and the SMS notices are mocks.** There is no DigiLocker or real bank connection.
- **Verifiers who compare notes can link a slip**, because its signatures are the same each time. Single-use copies would fix
  that, but would also break the fraud fingerprint.
- **A short PIN is the weak point.** Someone who copies the phone's storage could guess a 6-digit PIN offline. Fingerprint unlock on its own
  does not have this weakness, but the PIN always remains as a fallback.
- **Cash earnings are not covered.** Income slips only see money that reaches a bank account.

## Documentation

| Document | Read it for |
|---|---|
| [docs/details.md](docs/details.md) | The full design, and how it compares with DigiLocker, CKYC and Account Aggregator |
| [docs/setup.md](docs/setup.md) | Setup, phone testing and the post-quantum TLS check |
| [docs/demo.md](docs/demo.md) | The five-minute demo script |
| [docs/build-phases.md](docs/build-phases.md) | How it was built, phase by phase |
