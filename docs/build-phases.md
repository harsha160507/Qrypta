# Build Phases

How to build Qrypta from the current skeleton to the 5-minute demo in [details.md](details.md) §7.8. This is a solo build, so each phase ends with something that runs and can be shown, and later phases never block earlier ones from being demoable.

**Order at a glance**

| # | Phase | Depends on | Size | Demo step it unlocks |
|---|---|---|---|---|
| 0 | Setup and HTTPS | none | S | none |
| 1 | Crypto core | 0 | L | 4 (tampering fails) |
| 2 | Issuance | 1 | M | none |
| 3 | Wallet | 2 | L | none |
| 4 | Presentation and verification | 3 | L | 2 (share one fact) |
| 5 | Revocation and income slip | 4 | M | 3, 6 |
| 6 | Fraud layer | 4 (rules alone: 0) | M | 0, 5 |
| 7 | Upgrade without KYC | 3, 5 | M | 1 |
| 8 | Deploy and quantum-safe transport | all | S | 7 |
| 9 | Demo polish and rehearsal | all | M | all |

**Critical path:** 0 → 1 → 2 → 3 → 4. Nothing user-facing works until a slip can be issued, stored and verified. Phases 5, 6 and 7 can be done in any order after 4. The fraud rules engine (part of 6) needs only synthetic events, so it can be written and unit-tested in spare time at any point.

---

## Phase 0: Setup and HTTPS

**Goal:** the app runs on the laptop and opens on a phone over HTTPS.

- `npm install`, check `npm run dev` serves the home page.
- Create a Supabase project, run [supabase/migrations/001_init.sql](../supabase/migrations/001_init.sql) in the SQL editor, fill `.env.local` from [.env.example](../.env.example).
- **Get HTTPS onto the phone now, not in phase 8.** Passkeys (WebAuthn), the camera for QR scanning and service workers all need a secure context, and plain `http://192.168.x.x` does not count. Options, easiest first:
  1. A small VPS with a domain, Caddy in front (real certificate, and hybrid TLS works from day one).
  2. A tunnel to the laptop (e.g. a free tunnelling service) for development, Caddy for the final demo.
  3. Caddy's local CA on the LAN, installing its root certificate on the phone.
- Set up git and commit the skeleton.

**Done when:** the home page loads on the phone over `https://` with no certificate warning.

---

## Phase 1: Crypto core

**Goal:** every primitive the slips need, tested in isolation. Everything else builds on this, so it gets the most tests.

Files: [src/lib/crypto/](../src/lib/crypto/), [src/lib/sd/disclosure.ts](../src/lib/sd/disclosure.ts), [src/lib/status-list/bitstring.ts](../src/lib/status-list/bitstring.ts).

- `hybrid.ts`: key generation, `hybridSign`, `hybridVerify` with `@noble/curves` (Ed25519) and `@noble/post-quantum` (ML-DSA-65). Verify returns true only if **both** signatures pass.
- `canonical.ts`: already written; add tests that key order does not change the output.
- `disclosure.ts`: salt, encode `[salt, name, value]`, SHA-256 hash.
- `bitstring.ts`: create, set, check, compress (gzip via `CompressionStream`), decompress.
- `scripts/generate-issuer-keys.ts`: print the issuer keys as `.env` lines.

**Tests (Vitest):**
- Sign then verify passes.
- Changing one byte of the body fails.
- Dropping or corrupting either seal fails (this is demo step 4).
- A disclosure's hash matches the hash in `_sd`; an edited disclosure does not.
- Status bits round-trip through compression.

**Done when:** `npm test` passes and the tamper tests are green.

---

## Phase 2: Issuance

**Goal:** the bank can issue a double-sealed slip to a holder public key.

- [src/lib/issuer/keys.ts](../src/lib/issuer/keys.ts): load the secret keys from env (server only).
- [src/lib/slips/issue.ts](../src/lib/slips/issue.ts): claims → disclosures → `_sd`, allocate a status index, build the body, canonicalize, hybrid sign, write a row to `slips`.
- `GET /api/issuer/keys`: public keys for verifiers.
- `POST /api/issue`: takes holder keys and claim type, returns the slip and its disclosures.
- `/issuer` page: a form to pick a worker (mock data for Ravi), pick slip types, and issue.
- Slip types for the demo: AgeOver18, DrivingLicenceValid, IdentityVerified (masked Aadhaar), BankAccountVerified. Income comes in phase 5.

**Done when:** issuing from `/issuer` returns a slip whose seals verify with the phase 1 code, and a row appears in Supabase with no claim values in it.

---

## Phase 3: Wallet

**Goal:** the worker's phone holds slips, encrypted, behind a fingerprint or PIN.

Files: [src/lib/wallet/](../src/lib/wallet/), [src/app/wallet/page.tsx](../src/app/wallet/page.tsx), [public/](../public/).

- PWA: manifest icons (192 and 512 px), register `sw.js`, install to the home screen.
- Unlock: passkey with the PRF extension; PBKDF2 PIN fallback where PRF is not supported. Both produce an AES-GCM key.
- Holder keys: Ed25519 as a non-extractable WebCrypto key; ML-DSA-65 via noble, stored encrypted.
- Storage: slips encrypted in IndexedDB via `idb-keyval`.
- Receiving slips: for the demo, the wallet calls `/api/issue` with its own public keys after a mock "bank login".
- `SlipCard`: show type, issuer, expiry, both seals checked, holder keys.

**Watch out:** test PRF on the actual demo phone early. Support varies by browser and OS, so the PIN fallback is not optional.

**Done when:** the installed wallet on the phone shows Ravi's slips after unlocking, and IndexedDB holds only ciphertext.

---

## Phase 4: Presentation and verification

**Goal:** demo step 2. The delivery app asks for two facts, the phone shares only those, and the app shows green.

- `POST /api/sessions`: verifier creates a session with the required claims, a nonce and its verifier ID.
- `RequestQr`: shows `https://<host>/v/{sessionId}` as a QR.
- `QrScanner` in the wallet: scan, `GET /v/{sessionId}` to read the request.
- `DisclosurePicker`: preselect the facts the request asks for; the worker taps Share.
- [presentation/build.ts](../src/lib/presentation/build.ts): chosen disclosures plus the hybrid holder proof over `nonce + verifierId`.
- `POST /v/{sessionId}`: runs [presentation/verify.ts](../src/lib/presentation/verify.ts): both issuer seals, disclosure hashes, `exp`, nonce, both holder signatures. (Status check is added in phase 5.)
- `/verify` page polls the session and shows `VerifyResult` (red or green, plus which check failed).
- Same-phone flow: a deep link carrying the same URL instead of the QR. Low priority.

**Tests:** a replayed presentation with an old nonce fails; a presentation for a different verifier ID fails.

**Done when:** laptop shows the QR, phone scans and shares, laptop turns green and shows only the two facts.

---

## Phase 5: Revocation and income slip

**Goal:** demo steps 3 and 6.

**Revocation**
- `GET /api/status-list/[listId]`: serve the compressed bitstring (cache headers).
- `POST /api/revoke`: flip the bit, republish.
- Add the status check to verification; result `revoked`.
- Revoke button on `/issuer`.

**Income slip** ([src/lib/slips/income.ts](../src/lib/slips/income.ts))
- `buildIncomeClaims`: band and exact amount per month as separate disclosures, plus `fyToDate_band` and `monthsWithIncome`.
- Mock bank transactions for Ravi (April to November 2026) with a few excluded credits (self-transfer, loan, refund, cash), so the income rule visibly filters them.
- `POST /api/income/refresh`: re-issue with the new month, new status index, revoke the previous slip, `exp` = end of next month.
- Wallet: share bands by default; exact amounts need a second approval tap.
- `IncomeChart` on the verifier: bars per month.

**Done when:** the lender view shows April to November bands, exact amounts appear only after approval, a revoked slip shows red, and last month's superseded income slip also fails.

**As built:** run `supabase/migrations/002_revocation.sql` first. Demo path: wallet "Bank login & get slips" with the income slip covering through 2026-10, then "Refresh income slip" (jumps to the last completed month, 2026-11; the old one is revoked and kept on the phone marked superseded). On `/verify` pick QuickCash (lending): bands are shared by default, exact amounts only after the wallet's "Approve sharing exact amounts" tap. Choose the older version in the wallet's "Version to share" to show the superseded slip failing. Revoke any slip on `/issuer` ("Slips on record for this worker"). The refresh is triggered from the wallet here; in production it is a monthly job.

---

## Phase 6: Fraud layer

**Goal:** demo steps 0 and 5. This is the most original part of the project, so do not let it slip off the end.

- [fraud/rules.ts](../src/lib/fraud/rules.ts) `scoreEvent`: implement each rule from details.md §7.4. **Can start any time**, tested with hand-made events.
- [fraud/fingerprint.ts](../src/lib/fraud/fingerprint.ts): HMAC-SHA-256 of the slip ID with `FRAUD_FINGERPRINT_KEY`.
- After every verification, the verifier posts an event to `POST /api/fraud/events`, which stores it, loads the recent history for that fingerprint, scores it and writes an alert if the score is ≥ 70.
- `GET /api/fraud/alerts` and the `/operator` page with `AlertList`: the rule that fired and the log row (hash, verifier, time, result, location source; no claim values).
- Red alert also shown on the verifier's result screen.
- [scripts/demo-stacking.ts](../scripts/demo-stacking.ts): present one slip at 15 mock lending verifiers within a minute.
- A cron or manual cleanup that deletes events older than 30 days.

**Tests:** one test per rule, including the 5 vs 15 stacking thresholds and the weak IP vs strong verifier-site travel scores.

**Done when:** running the stacking script lights up a critical alert on `/operator`, and replaying a revoked slip raises "Revoked replay".

---

## Phase 7: Upgrade without KYC

**Goal:** demo step 1. An old classical-only slip is re-sealed under the double seal, bound to new hybrid keys, with no documents.

- Seed data: a legacy slip with `alg: "Ed25519"`, bound to an Ed25519-only holder key, already in Ravi's wallet.
- `GET /api/reissue/challenge`: one-time nonce stored in `reissue_nonces`.
- Wallet "Upgrade" button: create new hybrid keys, build the body with `newHolderKeys`, sign with the old key and with both new keys.
- `POST /api/reissue`: check the issuer's old seal, not revoked and not already upgraded, fresh nonce, old-key signature, both new-key signatures; then re-issue, revoke the old slip, set `superseded_by`.
- Enforce `REISSUE_CLASSICAL_CUTOFF`.
- Notice to the worker: a mock SMS/toast is enough for the demo.

**Tests:** swapping in different new keys fails; a second upgrade of the same slip fails; a reused nonce fails.

**Done when:** before/after slip views show one seal then two, new holder keys, and the old slip revoked.

---

## Phase 8: Quantum-safe transport (local)

**Goal:** demo step 7. No hosting: the project is run locally by whoever clones it ([setup.md](setup.md)).

- `next build && next start` behind Caddy on the laptop, using [Caddyfile.local](../Caddyfile.local) (`tls internal`).
- Check Caddy's version is built with Go 1.24 or later.
- `npm run check:tls -- localhost:8443 --insecure` (or Chrome DevTools → Security) shows the key exchange `X25519MLKEM768`.
- The phone runs the demo through the Cloudflare tunnel to the production build (`npm run build && npm start`).

**Done when:** the local Caddy check shows the hybrid key exchange.

---

## Phase 9: Demo polish and rehearsal

- A seed script that resets the database and wallet to the demo starting state in one command.
- Slip viewer showing sizes (measured: ≈20 KB for the two-slip demo presentation, ~7× one QR) to back up the "why not in the QR" point.
- README: say plainly that Supabase plays the neutral fraud-log operator.
- Rehearse the 5-minute script (details.md §7.8) at least three times, timing each step.
- Record a backup video of the full run in case the network fails on the day.

---

## If time runs short

Cut in this order, last item first to go:

1. Stretch goals: logistic regression score, animated multi-part QR offline mode, same-phone deep link.
2. Polish: shadcn/ui styling, income bar chart (a plain table works), worker upgrade notice.
3. Year rollover for the income slip (keep the monthly refresh).
4. Passkey PRF (keep the PIN unlock).

**Never cut:** the double seal with tamper tests, sharing one fact, revoked replay, loan stacking, and the upgrade without KYC. Those are the claims the pitch rests on.
