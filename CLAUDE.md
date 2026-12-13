# Qrypta

Quantum-safe reusable KYC wallet for gig workers. One Next.js 16 (App Router, TypeScript) app holds the issuer, wallet, verifier and fraud-operator screens plus the backend API routes. Solo hackathon build (track: FinTech, Fraud & Financial Security).

- Full design: [docs/details.md](docs/details.md). Build plan: [docs/build-phases.md](docs/build-phases.md). Setup: [docs/setup.md](docs/setup.md).
- Next.js 16 conventions: [AGENTS.md](AGENTS.md) (written by `next dev` itself; keep it) and `node_modules/next/dist/docs/`.
- This file is the working brief: everything needed to build without rereading details.md. details.md wins if they disagree.

## Progress

| Phase | Status | Notes |
|---|---|---|
| 0 Setup and HTTPS | **Done** (2026-12-13) | Supabase tables live with RLS, `.env.local` filled, tunnel verified on phone and laptop |
| 1 Crypto core | **Done** (2026-12-13) | 33 tests; see below |
| 2 Issuance | **Done** (2026-12-13) | 121 tests; see below |
| 3 Wallet | **Done** (2026-12-13) | 200 tests; still to check on the demo phone: passkey/PRF, installed PWA, IndexedDB in DevTools |
| 4 Presentation and verification | Next | Unlocks demo step 2 |
| 5 Revocation and income slip | Todo | |
| 6 Fraud layer | Todo | Rules engine can be built any time on synthetic events |
| 7 Upgrade without KYC | Todo | |
| 8 Deploy and quantum-safe transport | Todo | |
| 9 Demo polish and rehearsal | Todo | |

Critical path: 0 → 1 → 2 → 3 → 4. Then 5, 6, 7 in any order.

### What phase 0 delivered
- Skeleton: pages `/`, `/issuer`, `/wallet`, `/verify`, `/operator`; API route stubs returning 501; lib stubs that throw `"TODO"` (implement only in their phase).
- Real code already: slip types (`src/lib/types/slip.ts`), canonical JSON, base64url helpers, FY + income bands (`src/lib/slips/income.ts`), fraud rule thresholds (`src/lib/fraud/rules.ts`), `GET /api/health` → `{ ok: true, phase: 0 }`.
- Pinned deps: next ^16.5.1, react ^19.3.1, typescript ^7.0.2, tailwindcss ^4.3.5, vitest ^5.1.2, @noble/post-quantum ^0.8.0, @noble/curves ^2.5.0, @noble/hashes ^2.5.0, @supabase/supabase-js ^2.120.0 (`@simplewebauthn/browser` removed in phase 3: unused). Phase 3 added idb-keyval. Node ^22.12 || ^24 || >=26 (`engines`).
- Supabase schema `supabase/migrations/001_init.sql` with RLS enabled on all 5 tables (no policies: browser key can do nothing; server uses the service-role key).
- PWA manifest, unregistered `public/sw.js`, placeholder icons (`scripts/make-icons.mjs`).
- Dev HTTPS: `npm run tunnel` (Cloudflare quick tunnel); `allowedDevOrigins: ["*.trycloudflare.com"]`.
- Reviewed and tested by separate passes; one commit pushed to `main`.

### What phase 1 delivered
- `crypto/hybrid.ts`: `generateHybridKeys`, `hybridKeysFromSeeds`, `hybridSign` → `Seal {ed25519, mldsa65}` (base64url), `hybridVerify(msg, seal, pk)`: true only if both pass, never throws, rejects legacy keys/seals. Ed25519 verified strict (`zip215: false`).
- `sd/disclosure.ts`: `makeDisclosure` (rejects non-JSON values), `decodeDisclosure`, `hashDisclosure`, `verifyDisclosure(encoded, _sd)` → disclosure or null.
- `status-list/bitstring.ts`: 131072-bit default, MSB-first per byte (W3C); `compress`/`decompress` are **async**; out-of-range index throws `RangeError` (phase 4 must treat a throw as failure); 8 MiB decompression cap.
- `scripts/generate-issuer-keys.ts`: prints `ISSUER_ED25519_SK`, `ISSUER_MLDSA65_SK` (both 32-byte **seeds**) and `FRAUD_FINGERPRINT_KEY` to stdout; public keys to stderr. Phase 2 `issuer/keys.ts` must derive pairs with `hybridKeysFromSeeds`.

### What phase 2 delivered
- `issuer/keys.ts` (server-only): `issuerKeys()`, `issuerSecretKeys()`, `issuerPublicInfo()`; seeds from env via `hybridKeysFromSeeds`. Shared alg constant `HYBRID_ALG` in `types/slip.ts`.
- `slips/issue.ts`: `buildBody({..., _sd})` + `sealBody(body, sk)` (phase 7 re-seal reuses these), `buildSlip`, `issueSlips` (allocate once, seal all in memory, one all-or-nothing insert). `_sd` sorted.
- Slip id = base64url(SHA-256(canonical body)) (`slips/id.ts`); wallet/verifier must recompute it, never trust a sent id. Phase 6 fingerprints this id.
- `slips/store.ts` (server-only): status list id `"1"`, bits in `status_lists.bits` bytea (hex `\x..` via supabase-js); `allocateStatusIndexes(n)` = compare-and-swap on `next_index` with jittered backoff. Rows: id, type, holder keys, status list/index, alg, dates. No claim values.
- `slips/issue-request.ts` strict validation; `slips/issue-handler.ts` (413/400/404/generic 500); `http/read-body.ts` `readBodyCapped` (reuse in `/v/[sessionId]`, `/api/reissue`).
- Mock worker Ravi in `issuer/mock-workers.ts` (server-only); demo types AgeOver18, DrivingLicenceValid, IdentityVerified, BankAccountVerified, TTL 365 days.
- `/issuer` page: throwaway demo holder keys (public halves only), issue, in-browser verifier checks.
- Open for later phases: Phase 5: Postgres `set_bit` is LSB-first per byte, so revoke bit i with `set_bit(bits, (i>>3)*8 + (7-(i&7)), 1)`, atomically in SQL; decide whether `status.list` becomes a full URL. Status list "1" already has used indexes (next_index ≈ 98) from tests: harmless.

### What phase 3 delivered
- Mock bank login: `POST /api/bank/login` `{username, password}` (demo `ravi` / `pune-gig-2026`, `bank/demo-login.ts`, public on purpose), `POST /api/bank/logout`, `GET /api/bank/session`. Cookie `qrypta_bank`: HttpOnly, SameSite=Strict, `Path=/api`, 15 min, `Secure` when https or `X-Forwarded-Proto: https`. Token `v1.<payload>.<HMAC-SHA-256(SESSION_SECRET)>`, stateless (`bank/session.ts`, glue in `bank/session-server.ts`).
- `POST /api/issue` now: 401 without session, 415 unless JSON, body is `{holder, types}` only (`workerId` in body = 400), worker from session, 429 after 10 well-formed requests / 10 min / worker. Login: 30 attempts / 10 min per IP, plus 10 **failed** logins / 10 min per username (successes never count, so rehearsals cannot lock `ravi` out). Limiters in memory (`http/rate-limit.ts`), reset on restart. `/issuer` page logs in with the demo login, issues, logs out.
- Wallet key hierarchy (`wallet/crypto.ts`, `vault.ts`): random 256-bit DEK, wrapped (AES-GCM) under PIN-KEK (PBKDF2-SHA-256, 600k, 16-byte salt, min 6 chars) and optionally passkey-KEK (PRF output → HKDF-SHA-256, salt). Wrong PIN = tag failure → `WrongPinError`. AAD = `qrypta-wallet/v1/<record name>`. Adding a passkey later needs the PIN.
- IndexedDB (`qrypta-wallet`/`kv`): `meta` (salts, iterations, credential id, wrapped DEKs), `holder:ed25519` (non-extractable CryptoKey handle), `holder:secret` (sealed: ML-DSA sk + both pks), `slip:<random>` (sealed whole slip). Random record names, so slip ids stay encrypted. `KV` interface: `browserKV()` (idb-keyval) / `memoryKV()` (tests).
- Holder keys (`wallet/keys.ts`): WebCrypto Ed25519 non-extractable + noble ML-DSA-65; `holderSign` / `HolderSigner.sign` return a `Seal` that `hybridVerify` accepts. Unlock checks the CryptoKey matches the encrypted pk.
- Passkey (`wallet/passkey.ts`): raw `navigator.credentials` (not @simplewebauthn), local only, PRF salt via `eval.first`; second prompt if PRF output is not returned at create. Not enabled → `PrfUnsupportedError`, PIN still works.
- `slips/check.ts`: `checkSlip` (recomputed id, per-seal display + `hybridVerify` verdict, disclosures must cover every `_sd` hash exactly once, holder binding, expiry), `fetchIssuerInfo`, `readJson`. `hybridVerifyDetailed` in hybrid.ts is display only.
- `/wallet`: setup → locked → unlocked (SlipCards, "Bank login & get slips" fetches only missing types, checks each slip before saving, lock, add/remove passkey, delete wallet; locked screen has "Forgot PIN: delete wallet"). Unlock wipes keys if any record fails to decrypt. Auto-lock after 2 min hidden.
- PWA: manifest `id`, icons 192/512; `sw.js` v2 registered in production only (scope `/wallet`; dev unregisters): navigations network-first, `/_next/static/` and `/icons/` cache-first, `/api/` and `/v/` never cached.
- New env `SESSION_SECRET` (base64url ≥ 32 bytes).

## Fixed decisions (do not relitigate)
- One Next.js project, API routes on the Node runtime (`export const runtime = "nodejs"`). No separate backend, no ORM, no Docker, no Python/ML service.
- Crypto: `@noble/curves` Ed25519 + `@noble/post-quantum` ML-DSA-65 (FIPS 204). SHA-256 / HMAC from `@noble/hashes`.
- Selective disclosure: hand-written salted-hash, SD-JWT style (~100 lines). No SD-JWT library.
- Revocation: bitstring status list, downloaded whole by verifiers (issuer never learns who checks what).
- Storage: Supabase (Postgres) via plain `@supabase/supabase-js`. Wallet data stays on the phone in IndexedDB (`idb-keyval`), encrypted.
- Transport: dev = Cloudflare tunnel; demo = Caddy (Go 1.24+ build negotiates hybrid X25519MLKEM768 by default).
- Fraud: explainable rules in one TypeScript file; optional logistic regression later, same route.

## Actors
- **Issuer** = the worker's bank. Does KYC once (may pull DigiLocker), issues slips, is the **only** issuer of income slips, revokes, re-seals old slips.
- **Holder** = worker's wallet PWA at `/wallet`.
- **Verifier** = gig platform or lender at `/verify`.
- **Fraud-log operator** = neutral body run by verifiers (Supabase plays it in the demo; README must say so). Never the issuer.

## Slip format
One fact type per slip. Types: `IdentityVerified` (masked Aadhaar, last 4 only), `AgeOver18`, `IncomeRecordFY`, `BankAccountVerified`, `CityPin`, `DrivingLicenceValid`, `BackgroundCheckPassed`.

Signed body (canonical JSON, sorted keys, see `src/lib/crypto/canonical.ts`):
```
iss, sub: { ed25519, mldsa65 }   // holder public keys (mldsa65 absent only on legacy slips)
iat, exp, type
status: { list, index }
_sd: [ base64url(SHA-256(disclosure)) ... ]
alg: "Ed25519+ML-DSA-65"          // legacy: "Ed25519"
```
- Disclosure = base64url(JSON `[salt, name, value]`), random 16-byte salt. Only hashes go in the body.
- **Double seal:** `sig_classic = Ed25519.sign(body)`, `sig_pq = ML-DSA-65.sign(body)`. Valid only if **both** verify. Dropping or corrupting either must fail.
- Issuer secret keys live only on the server (`src/lib/issuer/keys.ts`, `import "server-only"`). Verifiers fetch and cache issuer public keys from `GET /api/issuer/keys`; never embed them.

### Income slip (`IncomeRecordFY`)
- Financial year 1 Apr–31 Mar (same as AIS). `fy: "2026-27"`, `coversThrough: "YYYY-MM"` = last completed month, `account: "XXXX4821"` masked.
- Disclosures per month: `month_YYYY-MM_band` and `month_YYYY-MM_amount` as **separate** disclosures, plus `fyToDate_band`, `monthsWithIncome`.
- Bands: ₹5k wide up to 25k (`0k-5k` … `20k-25k`), then `25k-35k`, `35k-50k`, `50k+` (`incomeBand()` already implemented).
- Counts as income: platform payouts, salary/contract, client payments. Excluded: self-transfers, loan disbursals, refunds/reversals, cash deposits.
- Wallet shares bands by default; exact amounts only after a second holder approval.
- Monthly refresh: re-issue with the new month, new status index, revoke previous, `exp` = end of next month. 1 April: new empty FY slip; previous year issued once more with all 12 months and stays valid.
- One income slip per bank; verifier can add them.

## Holder keys and wallet protection
- Holder key is hybrid too: Ed25519 + ML-DSA-65. Holder proof valid only if both verify.
- Ed25519: WebCrypto **non-extractable** key. ML-DSA-65: noble, stored **encrypted** in IndexedDB.
- Unlock: WebAuthn passkey with **PRF extension** → HKDF → AES-GCM key that decrypts slips and the ML-DSA key. Fallback: PIN → PBKDF2. PRF support varies; the PIN path is mandatory.
- Lost phone: bank login (no new KYC) → revoke all slips bound to old holder keys → re-issue to new wallet.
- Passkeys, camera and service worker need https: test on the phone via the tunnel URL.

## Presentation (`/verify` ↔ `/wallet`)
1. Verifier `POST /api/sessions` → session `{required claims, nonce, verifierId}`; shows QR with only `https://<host>/v/{sessionId}`.
2. Wallet scans, `GET /v/{sessionId}`, picks matching disclosures, builds presentation: body + both issuer sigs + chosen disclosures + holder proof signing `nonce + verifierId` with both holder keys.
3. Wallet `POST /v/{sessionId}`. Same-phone flow: deep link with the same URL (low priority).
- The slip never goes in the QR: ML-DSA-65 sig 3,309 B, pk 1,952 B; fixed overhead ≈ 8.7 KB; presentation ≈ 12–15 KB base64url vs ~2,953 B max QR. Animated multi-part QR = optional offline fallback only.

## Verification order (`src/lib/presentation/verify.ts`)
1. Both issuer seals (cached issuer keys). Reject if either fails → `failed_seal`.
2. Hash each disclosure, must be in `_sd` → `bad_disclosure`.
3. `exp` → `expired`; nonce + verifierId; both holder-binding sigs against `sub` → `bad_holder_proof`.
4. Status list bit at `status.index` → `revoked`.
5. Post fraud event (below). Result types in `VerifyResult`.

## Revocation
Issuer flips the bit, republishes `GET /api/status-list/[listId]` (gzip via `CompressionStream`, base64url, cache headers). Superseded income slips and upgraded slips are revoked the same way.

## Fraud layer (the most original part: never cut)
Event: `{slipFingerprint, verifierId, verifierCategory, result, geoHint, geoSource, viaVpn, timestamp}`.
- `slipFingerprint = HMAC-SHA-256(slipId, FRAUD_FINGERPRINT_KEY)`; key held by verifiers only, never the issuer.
- Stores no name, Aadhaar digits, claim values or images. Delete rows after ~30 days.
- `verifierCategory`: lending, delivery, ride_hailing, home_services, insurance, other. `geoSource` strongest first: verifier_site, device_gps, ip.

| Rule | Logic | Score |
|---|---|---|
| Loan stacking | same fingerprint at ≥5 distinct `lending` verifiers in 60 min (≥15 = critical) | +40 / +80 |
| Revoked replay | status bit set | +100 (block) |
| Impossible travel | two cities >300 km apart within 30 min | +10 (ip) / +30 (gps or site) |
| Network masking | VPN/proxy/datacentre IP | +15 |
| Fresh-slip burst | ≥3 verifiers within 10 min of issuance | +20 |
| Failed-seal probing | repeated failed verifications for one fingerprint | +30 |

Alert when score ≥ 70 (`ALERT_THRESHOLD`): red on verifier screen and `/operator`. Location is deliberately a weak signal; stacking, replay and probing need no location. Demo hook: `scripts/demo-stacking.ts` (one slip at 15 mock lenders in a minute).

## Upgrade without KYC (`/api/reissue`)
1. Wallet makes new hybrid holder keys.
2. `GET /api/reissue/challenge` → `{nonce, expiresAt}` (single use, minutes; table `reissue_nonces`).
3. Body `{ oldSlip (body + old issuer sig), newHolderKeys: {ed25519, mldsa65}, nonce, issuerId, timestamp }`.
4. `sig_old` = old holder key over hash(body) (both old sigs if old key was hybrid); `sig_new_ed`, `sig_new_pq` = new keys over the same body.
5. Issuer checks in order: own old seal; not revoked / not already upgraded; nonce fresh and unused; `sig_old`; both new sigs.
6. Re-sign same claims with double seal, `sub = newHolderKeys`, new status index, revoke old, set `superseded_by`, notify worker (mock toast/SMS).
- After `REISSUE_CLASSICAL_CUTOFF` refuse classical-only requests (bank login path instead). One upgrade per slip.
- Demo must show: swapped-in different new keys → rejected.

## Code map
```
src/app/{issuer,wallet,verify,operator}/page.tsx   screens
src/app/api/issue | revoke | status-list/[listId] | issuer/keys
src/app/api/reissue | reissue/challenge | income/refresh
src/app/api/sessions | fraud/events | fraud/alerts | health
src/app/api/bank/login | logout | session          mock bank login (session cookie for /api/issue)
src/app/v/[sessionId]/route.ts                      wallet ↔ verifier session (GET request, POST presentation)
src/lib/types/slip.ts        shared types (single source of truth)
src/lib/crypto/              canonical.ts, encoding.ts, hybrid.ts (double seal)
src/lib/sd/disclosure.ts     salted-hash disclosures
src/lib/status-list/         bitstring revocation
src/lib/slips/               issue.ts, income.ts, check.ts (client-side slip checks)
src/lib/presentation/        build.ts (wallet), verify.ts (verifier)
src/lib/wallet/              crypto.ts, storage.ts, keys.ts, passkey.ts, vault.ts (browser APIs; no server imports)
src/lib/bank/                session.ts, session-server.ts (server-only), demo-login.ts
src/lib/fraud/               fingerprint.ts, rules.ts
src/lib/db/supabase.ts       public-key client; supabase-admin.ts = service role, server-only
src/lib/issuer/keys.ts       issuer secret keys, server-only
src/components/              RequestQr, QrScanner, SlipCard, DisclosurePicker, VerifyResult, IncomeChart, AlertList
supabase/migrations/         schema (slips, status_lists, reissue_nonces, verification_events, fraud_alerts)
scripts/                     generate-issuer-keys.ts, demo-stacking.ts, make-icons.mjs
tests/                       Vitest
```

## Data rules
- Never store raw Aadhaar, document images, names or claim values server-side. Only slip ids, hashes, status, pseudonymous log rows.
- Never commit `.env*` (except `.env.example`), `/keys/`, `*.pem`.
- Service-role / secret key never in a `NEXT_PUBLIC_` variable or client code.

## Gotchas (learned in phase 0)
- noble packages are ESM-only; import subpaths with `.js`: `@noble/post-quantum/ml-dsa.js`, `@noble/curves/ed25519.js`, `@noble/hashes/sha2.js`, `@noble/hashes/hmac.js`.
- Vitest aliases `server-only` to its no-op module (`vitest.config.mts`), so server modules are testable.
- Next 16 has no `next lint` and `next build` does not lint; there is no lint script.
- npm 11 warns that esbuild's postinstall is not in allowScripts: harmless (`tsx` works).
- `public/sw.js` is registered only by production builds; bump `VERSION` in it when caching rules change. Test the installed PWA with `npm run build && npm start` plus the tunnel, not `npm run dev`.
- Windows: stopping `npx next start` does not kill the node child; stop servers by PID tree (`taskkill /PID <pid> /T /F`).
- Gitignore rules for root folders need a leading slash (`/keys/`); `keys/` once hid `src/app/api/issuer/keys/`.
- noble `verify` throws on wrong-length input; always go through `hybridVerify`. `ml_dsa65.sign(msg, sk)` is message-first and hedged (non-deterministic sigs).
- Holder Ed25519 is a WebCrypto non-extractable key: phases 3/4 sign that half with WebCrypto, not `hybridSign`; its sigs still verify with noble.
- Phase 7 needs a separate, explicitly named `classicalVerify` for legacy Ed25519-only slips (before `REISSUE_CLASSICAL_CUTOFF` only). Never loosen `hybridVerify`.
- Wallet modules run in Node tests unchanged (Node 22+ WebCrypto has Ed25519, PBKDF2, HKDF, AES-GCM); IndexedDB is swapped for `memoryKV()`. Pass `{ iterations }` low in tests; 600k is the default.
- WebCrypto calls want `Uint8Array<ArrayBuffer>`: wrap noble output with `buf()` from `wallet/crypto.ts`.
- `WebAuthn create/get` need a fresh user gesture on iOS Safari: start the passkey call first in a click handler, before PBKDF2 or fetches.
- Bank session tokens are stateless: logout clears the cookie only; a copied token stays valid until `exp` (15 min).
- `qrypta.localhost` in the Caddyfile is not reachable from a phone; fix in phase 8.
- Wallet data, passkey (RP ID) and the installed PWA are per origin: a new quick-tunnel URL = a new empty wallet. Keep one tunnel running through phone testing and the demo; phase 8 needs a stable host.
- With a 6-digit PIN, a copied IndexedDB can be brute-forced offline despite PBKDF2 600k; the passkey path has no such weakness. Non-extractable keys are safe from scripts, not from forensic access to the browser profile.

## Phase workflow
Each phase: a builder pass implements it, a tester pass runs everything independently, a reviewer pass checks it against the phase's "Done when" in docs/build-phases.md. Fix review findings, rerun checks, then commit and push.

Commits go directly to `main` on https://github.com/harsha160507/Qrypta, authored as `harsha160507`. No AI/tool attribution, no `Co-Authored-By` trailers, no generated-by lines in commits, PRs, code or docs.

## Commands

- `npm run dev`: dev server on http://localhost:3000
- `npm run tunnel`: Cloudflare quick tunnel (https) to the dev server, for phone testing
- `npm test`: Vitest
- `npm run build` / `npm start`: production build and server
- `npm run keys:issuer`: generate issuer keys (phase 1)
- `npm run demo:stacking`: loan-stacking demo (phase 6)
- `node scripts/make-icons.mjs`: regenerate placeholder PWA icons

## Checks

gstack:verify: npx tsc --noEmit
gstack:verify: npm test
gstack:verify: npx next build
