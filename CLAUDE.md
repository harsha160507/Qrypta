# Qrypta

Quantum-safe reusable KYC wallet for gig workers. One Next.js 16 (App Router, TypeScript) app holds the issuer, wallet, verifier and fraud-operator screens plus the backend API routes. Solo hackathon build (track: FinTech, Fraud & Financial Security).

- Full design: [docs/details.md](docs/details.md). Build plan: [docs/build-phases.md](docs/build-phases.md). Run locally (no hosting; the guide for repo viewers): [docs/setup.md](docs/setup.md).
- Next.js 16 conventions: [AGENTS.md](AGENTS.md) (written by `next dev` itself; keep it) and `node_modules/next/dist/docs/`.
- This file is the working brief: everything needed to build without rereading details.md. details.md wins if they disagree.

## Progress

| Phase | Status | Notes |
|---|---|---|
| 0 Setup and HTTPS | **Done** (2026-12-13) | Supabase tables live with RLS, `.env.local` filled, tunnel verified on phone and laptop |
| 1 Crypto core | **Done** (2026-12-13) | 33 tests; see below |
| 2 Issuance | **Done** (2026-12-13) | 121 tests; see below |
| 3 Wallet | **Done** (2026-12-13) | 200 tests; phone-checked on Android Chrome: passkey/PRF unlock, installed PWA, PIN, auto-lock |
| 4 Presentation and verification | **Done** (2026-12-13) | 275 tests; phone-checked: camera scan over the tunnel, laptop QR → phone share → green with only 2 facts, replay refused |
| 5 Revocation and income slip | **Done** (2026-12-14) | 400 tests; migration 002 applied; phone-checked: bands-only share, approval tap for amounts, incomplete warning, refresh, superseded slip red, revoke red |
| 6 Fraud layer | **Done** (2026-12-14) | 474 tests; migration 003 applied; stacking script → critical alert on `/operator` checked on Supabase; phone-checked: fraud note on share, revoked replay red on `/verify` and `/operator` |
| 7 Upgrade without KYC | **Done** (2026-12-14) | 535 tests; no migration; live-checked on Supabase: legacy issue → swapped keys 403 → upgrade (2 seals) → second upgrade 409 → old bit set in `/api/status-list/1`; phone-checked on Android Chrome (production build over the tunnel, 585 tests green): empty wallet → classical-only slips (1 seal) → swapped keys refused → upgrade 2 slips (2 seals, mock SMS logged) → SwiftDrop share green; server side: old rows revoked with `superseded_by`, new rows hybrid, nonces used, old bits set and new bits clear |
| 8 Quantum-safe transport (local) | **Done** (2026-12-14) | 585 tests; no migration; **no hosting** (decided 2026-12-14: repo viewers run it locally, docs/setup.md; Azure deploy and docs/deploy.md dropped); local Caddy check (Caddy v2.11.9 / Go 1.26.0, `Caddyfile.local`, `tls internal`): X25519MLKEM768 via `check:tls` and `openssl s_client`, `/api/health` through Caddy, spoofed XFF ignored |
| 9 Demo polish and rehearsal | **Code done** (2026-12-14); rehearsals ×3 and backup video pending (human) | 651 tests; no migration; `demo:reset` dry-run checked on Supabase (`--yes` not yet run there); live: 2-slip presentation 19,842 B in the verifier poll, `/v/` response still `{result, detail}`; rehearsal kit `docs/demo.md` |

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
- (Done in phase 5: LSB-first `set_bit` handled in SQL; `status.list` stays `"1"`.) Status list "1" already has used indexes (next_index ≈ 98) from tests: harmless.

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

### What phase 4 delivered
- Types (`types/slip.ts`): `RequestedSlip {type, claims}`, `PresentationRequest`, `SlipPresentation {body, seal, disclosures}`, `Presentation {v:1, sessionId, nonce, verifierId, slips[], holderProof: Seal}`. **One** hybrid holder proof covers all slips (demo request = 2 slips); all slips must share one `sub`.
- Holder proof bytes (`presentation/message.ts`): `utf8(canonicalize({ctx:"qrypta-presentation/v1", sessionId, nonce, verifierId, slips:[{id: slipId, disclosures:[sha256 hashes, presented order]}]}))`, signed by both holder keys (`HolderSigner.sign`). `ctx` = domain separation (phase 7 reissue must use its own ctx). Verifier rebuilds it from its **session record**, never from echoed fields.
- `presentation/verify.ts` `verifyPresentation(p, ctx)` → `{result, detail, checks[5], claims, slipIds}`, stops at the first failure: issuer seals (also `iss` match, `alg` hybrid) → `failed_seal`; disclosures in `_sd`, no repeats, **exactly** the requested slips and facts (extras rejected, not ignored; missing fails) → `bad_disclosure`; `exp` → `expired`; echoed session/nonce/verifier + one shared hybrid `sub` + both holder sigs → `bad_holder_proof`; status via optional `isRevoked(ref)` hook (omitted = `status` row `null`, shown "phase 5", never faked; a throw fails closed as `revoked`). Claims only returned when valid. `slipIds` recomputed for phase 6, not stored.
- `presentation/request.ts`: strict parsers `parseRequired`, `parsePresentation` (rebuilds bodies, unknown keys = 400, a missing seal half parses so it fails as a verdict), `parsePresentationRequest` (wallet side). Caps: 4 slip types, 16 claims each, presentation 64 KiB (2 slips ≈ 20 KB), session body 4 KiB.
- Demo verifiers (`presentation/verifiers.ts`): `swiftdrop-delivery` (AgeOver18.ageOver18 + DrivingLicenceValid.licenceValid), `cityride-rides`, `homefix-services`. Session body `{verifierId, required}`; verifier must be in the list, category comes from the list, and `required` must be a subset of that verifier's own list (else 400), so a verifier's name cannot be borrowed to ask for other facts.
- Sessions (`session-store.ts`, live one on `globalThis` in `session-server.ts`): **in memory only** (demo limitation: lost on restart, one process; no DB table). Ids 16 random bytes, nonce 32, poll token 32. Pending 5 min; single use (`claim()` is synchronous: a well-formed POST uses the session whatever the verdict; malformed 400 and issuer-key 500 do not); outcome (with facts) dropped 5 min after completion, expired tombstones too. Max 500 live sessions (503); when full, finished and expired records are evicted first.
- Handlers (`session-handler.ts`, deps injected) + routes: `POST /api/sessions` (201 `{sessionId, pollToken, path, verifier, required, expiresAt}`), `GET /api/sessions/[sessionId]` (needs `X-Poll-Token`; pending/verifying/done+outcome/expired), `GET /v/[id]` (request JSON; 404/409 used/410 expired; a browser `Accept: text/html` gets 303 → `/wallet?request=/v/{id}`, so a phone camera app opening the QR lands in the wallet), `POST /v/[id]` (415 unless JSON, 413, 400, 404/409/410, else 200 `{result, detail}`). All `no-store`. Rate limits per client address (`http/client-key.ts`, moved from bank): create 30/10 min, present 30/10 min, reads+polls 1,200/10 min.
- UI: `RequestQr` (`qrcode`, URL only + copy), `QrScanner` (`html5-qrcode` `Html5Qrcode`, `useBarCodeDetectorIfSupported` = native BarcodeDetector else bundled ZXing; dynamic import; StrictMode-safe), `DisclosurePicker` (requested facts preselected, nothing else selectable, "N other facts stay on your phone"), `VerifyResult` (green/red, per-check pass/FAIL/not run/phase 5, facts only when valid). `/verify`: pick platform, create QR, poll 1.5 s, "Same device? Open in wallet" link. `/wallet`: "Scan to share" (`ShareFlow.tsx`: scan or paste link → GET → pick → sign → POST → verdict); `?request=` handled after unlock and stripped from the address bar. Wallet accepts **same-origin** `/v/{22-char id}` links only.
- No new deps (`qrcode` ^1.5.4, `html5-qrcode` ^2.3.9 already there). Verified: 275 tests; `next start` + script: bank login → real `/api/issue` → session → presentation 19.8 KB → valid, replay 409, poll shows only the 2 facts.

### What phase 5 delivered
- Migration `002_revocation.sql` (**not applied yet**; until it is, issuance fails on the new columns): `slips.worker_ref` (bank record id, never a name), `revoked_at`, `covers_through` (income only, month label, no amount). SQL functions, `service_role` only, not `security definer`: `revoke_status_index` (one UPDATE, `set_bit(bits, (i/8)*8 + (7 - i%8), 1)`), `revoke_slip(id, successor?)` → `revoked | not_found | already_superseded | already_revoked` (the last two only with a successor; nothing changes), `supersede_income(worker, new_id)` (locks and revokes every older live income slip, no cap).
- `status.list` stays `"1"` (existing slips valid); it means `/api/status-list/1` on this origin. `status-list/publish.ts`: `pgBitPosition`, publisher (gzip+base64url, 2 s cache, revoke invalidates), `createStatusChecker` (whole list, 5 s timeout; any failure throws → `revoked`).
- `slips/registry.ts` (`SlipRegistry` + `memoryIssuerStore()` mirroring the SQL), Supabase versions in `store.ts`; `slips/server.ts` `issuerGlobals()` on `globalThis`, `configureIssuerBackend()` for tests.
- Routes: `GET /api/status-list/[listId]` (`max-age=5`), `POST /api/revoke {slipId}`, `GET /api/slips`, `POST /api/income/refresh`; all bank-session routes 401 → 415 → 413 → 400 (`http/bank-route.ts`); another worker's slip = 404. `/v/` POST passes `isRevoked`.
- Income: months in IST; `buildIncomeClaims` → `fy, coversThrough, account`, per month `month_M_band` + `month_M_amount` (separate), `fyToDate_band` (₹50k bands to `5L+`), `monthsWithIncome`. Mock credits (`issuer/mock-transactions.ts`) Apr–Nov 2026 with excluded kinds; 1,51,450, 7 months.
- `/api/issue` takes `IncomeRecordFY` + optional `coversThrough` (April .. last completed month of that FY; demo: `2026-10`), `exp` = end of next month; 409 if a live slip covers a later month; then `supersede_income` (a failure there is logged, slips still returned).
- Refresh `{slip:{body,seal}, coversThrough: <disclosure>}`: own seal + disclosure in `_sd` + matches `covers_through`; 404 not yours; 409 expired / revoked / superseded / already current / FY complete; jumps to the last completed month (capped at March of the slip's FY); old slip revoked with `superseded_by`, else the new slip is withdrawn (409 race, 500 error).
- Optional facts: `RequestedSlip.optional`, ≤ 32 names per slip; required must all be there, nothing outside required ∪ optional. Session optional cannot be promoted to required. Lender `quickcash-lending`: base facts required, 12 bands + 12 amounts optional.
- Wallet: amounts gated by "Approve sharing exact amounts" (`presentation/selection.ts`), version select, income get/refresh buttons, superseded slip kept with Remove (demo step 6), status-list check on unlock / back in view / after a share; revoked slips count as missing. Verifier: status row pass/FAIL, `IncomeChart` with an "Incomplete: N months not shared" warning. `/issuer`: revoke per slip.
- 400 tests (+125: phase5, phase5-adversarial, phase5-review). Live read of `GET /api/status-list/1` parses the real bytea.

### What phase 6 delivered
- Migration `003_fraud.sql` (applied 2026-12-14; without it the Supabase fraud log fails: verdicts unchanged, verifier sees "Fraud log unavailable"): `verification_events.issued_at`, `fraud_alerts.event_id` (FK, `on delete cascade`) + `severity`, time indexes.
- `fraud/rules.ts` `scoreEvent(event, history)` → `{score, hits[{rule, name, score, detail}], alert (≥ 70), severity none|low|high|critical (≥ 80 or block), block (revoked replay)}`. Pure; history may include the event itself (skipped by `id`). Windows use |t − h.timestamp|: rows stamped slightly later still count, because concurrent events are stamped before insert and land in any order (the one that reads last sees them all). Rules: stacking = distinct `lending` verifier ids in 60 min incl. this one, only when this event is a lender (5 → +40, 15 → +80, not added); revoked replay = `result revoked` → +100; travel = known cities (`fraud/geo.ts`, 14 Indian cities, haversine) > 300 km in 30 min, score by the **weaker** source of the pair (ip +10, gps/site +30), max one hit; masking = `viaVpn` +15; burst = ≥ 3 distinct verifiers between `issuedAt` and +10 min; probing = ≥ 3 of `failed_seal | bad_holder_proof | bad_disclosure` in 60 min, this one included. `EventResult` adds `bad_holder_proof`, `bad_disclosure`, `rejected` (failed on another slip), `error`.
- `fraud/fingerprint.ts`: `slipFingerprint(slipId, keyBytes)` = base64url HMAC-SHA-256 (43 chars); `parseFingerprintKey` (base64url ≥ 32 bytes). Key read only in `fraud/server.ts` (server-only); no issuer module imports fraud code.
- `fraud/log.ts`: `FraudStore` + `memoryFraudStore()`, `recordEvent` (insert first, then load 60 min history, score, alert row if ≥ 70; retention sweep ≤ once an hour), `summarize`. `log-store.ts` Supabase version (server-only); `retention.ts` 30-day delete (alerts, then events). `recorder.ts` `createFraudRecorder` → `FraudSummary` `{status:"ok", ...}` or `{status:"unavailable"}` on any error or after 4 s. `fraud/server.ts` `fraudGlobals()` (Supabase; `FRAUD_LOG=memory` = in-process log), `configureFraudBackend()` for tests.
- `/v/` POST: after every well-formed presentation (any verdict), one event per slip via `deps.fraud` before `complete()`. `slipOutcomes`: `verifyPresentation` now returns `failedSlip` (slip-specific failures) and `statusUnavailable`; the failing slip gets the verdict, its partners `rejected`; holder-proof failures blame all; unreadable status list → `error` (never `revoked`). Slip ids recomputed from the sent body even when the seal fails (a stripped/corrupted seal keeps the real id; a changed byte makes a new one). `issuedAt` only for slips whose seal verified. Summary stored in the session outcome (`outcome.fraud`, verifier poll only); the wallet response is unchanged.
- Verifiers: `site` city (in-person demo platforms = Pune, `verifier_site`; lenders online = no location), `hidden` mock lenders `mocklender-01..15` (lending, ask `IdentityVerified.identityVerified`), `LISTED_VERIFIERS` for /verify. No IP geolocation or VPN detection in-app (only via the external route).
- `POST /api/fraud/events` (external members): unset or < 32 chars `FRAUD_MEMBER_TOKEN` = 503 → 429 (600/10 min/IP, counted **before** the token check so guesses are throttled) → 401 (`Authorization: Bearer <token>`) → 415 → 413 (2 KiB) → 400 (strict: unknown keys, 43-char fingerprint, known city only, `issuedAt` ≤ now + 5 min) → 201 score. Server clock only. `GET /api/fraud/alerts`: 50 newest alerts (hits + the raising log row) and 50 newest rows, fingerprints cut to 12 chars, no auth (demo; pseudonymous), 600/10 min/IP.
- UI: `/operator` polls every 3 s (`AlertList`: alert cards, log row, recent rows). `VerifyResult`: red fraud banner above the verdict on alert, small note otherwise, amber "unavailable".
- `npm run demo:stacking [-- <url>]`: bank login → fresh IdentityVerified slip (Node holder keys) → 15 lender sessions → prints the newest alert raised during this run (live: critical, 100 = stacking 80 + burst 20, 1.3 s). `npm run fraud:cleanup [-- --days N]` (tsx `--env-file=.env.local`).
- 435 tests (+35 in `tests/phase6.test.ts`).

### What phase 7 delivered
- `crypto/classical.ts`: `classicalVerify` / `classicalSign`, Ed25519 only, strict, for legacy slips and legacy holder keys on the upgrade path **only**. `hybridVerify` unchanged.
- Legacy demo seed: `slips/legacy.ts` + `POST /api/issue/legacy` (bank session, `{holder:{ed25519}, types}` KYC types only, shares Ravi's `/api/issue` limit, refused after the cutoff). Slip `alg: "Ed25519"`, `sub: {ed25519}`, seal `{ed25519}`, `iat` backdated 300 days (TTL 365). Row `alg 'Ed25519'`, `holder_mldsa65 null` (`SlipRow` widened). Verifiers refuse it (`failed_seal`).
- Protocol (`reissue/message.ts`): signed bytes `utf8(canonicalize({ctx:"qrypta-reissue/v1", oldSlipId (recomputed), newHolderKeys, nonce, issuerId, timestamp}))`. `sigOld` = old `sub` (Ed25519 alone if legacy, both halves if hybrid); `sigNew` = both new keys. Body `{request:{oldSlip:{body,seal}, newHolderKeys, nonce, issuerId, timestamp}, sigOld, sigNew}`, 32 KiB.
- `POST /api/reissue` (`reissue/handler.ts`, no login, 30/10 min/address, 415 → 413 → 400 → 429): issuerId; classical (one-seal or Ed25519-only `sub`) needs the window open (403 `classical_cutoff`); own seal (`bad_seal`); new keys ≠ old; registry: unknown 404, superseded/revoked/expired 409; timestamp ±5 min (`stale`); nonce consumed (409 `bad_nonce`); `sigOld` (403 `bad_old_signature`); `sigNew` (403 `bad_new_signature`). Then re-seal the **same** type, `_sd` and `exp`, `sub` = new keys, new status index, `iat` = now; row keeps `worker_ref`, `covers_through` and the **old `issued_at`** (so `supersede_income` still orders it correctly); `revoke_slip(old, new)`; a lost race / revoke error withdraws the new slip. Response `{slip:{id,body,seal}, supersedes, notice}` + reason codes. Notice = mock SMS log line (`reissue/server.ts mockNotify`, worker id only).
- `GET /api/reissue/challenge` → `{nonce (32 B), expiresAt (5 min)}`, 60/10 min/address, rows in `reissue_nonces`; consume = one conditional UPDATE … RETURNING; expired rows purged (> 1 h old, at most every 10 min). `memoryNonceStore()` for tests; `configureReissueBackend()`.
- `REISSUE_CLASSICAL_CUTOFF` (`reissue/policy.ts`): `YYYY-MM-DD` = through that whole day UTC; full ISO must carry a zone; unset/invalid = closed (fail closed). Read once when the server's reissue globals are built.
- Wallet: legacy key `holder:legacy-ed25519` (non-extractable) + sealed `holder:legacy`; `legacyHolder(kv, w, {create})`, `saveLegacySlips`. `reissue/build.ts` `signReissue` / `upgradeSlip` (checks the returned slip keeps type and `_sd` and is bound to the new keys; attaches the wallet's own disclosures). The new keys are the wallet's existing hybrid holder keys (§7.7 step 1 "if it does not already have one"). UI: "Demo: add last year's classical-only slips" (only when no legacy, AgeOver18 or DrivingLicenceValid slip is held), amber "Upgrade N slips" panel, "Demo: try it with swapped-in keys" (expects `bad_old_signature`). Partial failures refresh the list; an `already_upgraded` slip is skipped; if the bank upgraded but the phone could not keep the slip, the error says to use bank login. `checkSlip` returns `legacy {sealOk, boundToLegacyKey, ok}` (`ok` stays false for legacy); `SlipCard` shows "classical only", one seal, "no ML-DSA-65 seal (1 of 2)".
- Tests: `tests/phase7.test.ts` (21) + `tests/phase7-adversarial.test.ts` (40).

### What phase 8 delivered
- Caddy: `Caddyfile` (site `{$QRYPTA_HOST}`, Let's Encrypt, HSTS 1 y no preload) and `Caddyfile.local` (`https://localhost:{$QRYPTA_LOCAL_PORT:8443}`, `tls internal`, `skip_install_trust`, no HSTS) both `import deploy/qrypta.caddy` (snippet `(qrypta)`: zstd/gzip, nosniff, `X-Frame-Options DENY`, Referrer-Policy, COOP same-origin, Permissions-Policy allowing only `camera` + `publickey-credentials-get/create` for self, `-Server`, `-Via`, `reverse_proxy {$QRYPTA_UPSTREAM:127.0.0.1:3000}` with `header_up -Cf-Connecting-Ip`). `trusted_proxies` deliberately unset: Caddy replaces a client-sent `X-Forwarded-For` with the peer address. Both Caddyfiles set global `servers { protocols h1 h2 }` (no HTTP/3, no `alt-svc`; 443/udp stays closed) so Chrome always shows the TCP TLS 1.3 handshake in DevTools; production has a commented `email` line for Let's Encrypt.
- `TRUSTED_PROXY` (`http/client-key.ts`): `caddy` = right-most `X-Forwarded-For` entry; `cloudflare` = `CF-Connecting-IP` only; `none`/unset/invalid (warned once) = no header trusted. IPv4 keyed per address; IPv6 per **/64** (`a:b:c:d::/64`, expanded, lower case, no leading zeros), IPv4-mapped `::ffff:a.b.c.d` = the IPv4 key, zone ids (`%`) refused. Header missing or not an IP (`net.isIP`, ≤ 45 chars) → `SHARED_KEY` `"shared"` (all clients one bucket). Read from env per call. Every limiter keyed by address goes through `clientKey` (bank login, sessions, polls, `/v/`, status list, reissue + challenge, fraud events + alerts). Vitest sets `TRUSTED_PROXY=caddy` (`vitest.config.mts` `test.env`) so route tests can vary XFF.
- `npm run start:prod` = `next start -H 127.0.0.1 -p 3000` (only Caddy reaches it).
- Rate limiter (`http/rate-limit.ts`): when the 10,000-key table is full after sweeping expired windows, a new key is not refused but counted in one shared overflow bucket (`OVERFLOW_KEY` `"\0overflow"`, same limit, kept outside the table); keys already in the table keep their own windows. `retryAfterMs(key)` = ms until that key's window ends.
- `GET /api/reissue/challenge`: after the per-address 60/10 min, a global `challengeGlobalLimiter`, `CHALLENGE_GLOBAL_LIMIT` = 3,000/10 min (≤ 18,000 rows/h); per-address refusals do not use the global budget. Both 429s send `Retry-After` = ceil(seconds until that limiter's window ends).
- Operator auth: `OPERATOR_TOKEN` (≥ 32 chars, `MIN_OPERATOR_TOKEN_LENGTH`) on `GET /api/fraud/alerts`, `Authorization: Bearer` (parsed `/^Bearer\s+(\S+)$/i`, same for the member token); `checkOperatorAccess` 503 (unset/short/any whitespace: `tokenConfigured` needs `/^\S{32,}$/`, same for `FRAUD_MEMBER_TOKEN`; dev too: fail closed) → 429 (600/10 min/address, counted before the token) → 401; `safeEqual` compare. `/operator` asks for the token once (validated at submit: printable ASCII, ≥ 32), keeps it in `sessionStorage` (`qrypta-operator-token`), forgets it on 401 or if the stored value is invalid, "Forget token" link. `demo:stacking` sends it (tsx `--env-file-if-exists=.env.local`); on 401/503 it reads the last lender's verifier poll (`outcome.fraud`) instead, prints "Alert raised; open /operator …" and exits 0.
- `npm run check:tls -- <host[:port]|url> [--insecure] [--ca file]` (`scripts/check-tls.ts`): Node `tls` handshake offering `X25519MLKEM768:X25519:P-256`, reports `getEphemeralKeyInfo().name`, exit 1 unless X25519MLKEM768 over TLS 1.3; then a classical-only handshake (info). Needs Node with OpenSSL 3.5 (here Node 26.8.2 / OpenSSL 3.5.8); `openssl s_client -groups X25519MLKEM768` fallback documented. `npm run check:caddy [-- <bin>]` parses `caddy build-info` → PASS if Go ≥ 1.24.
- Server-only files, **unused** since the no-hosting decision, kept for reference: production `Caddyfile` (`{$QRYPTA_HOST}`, Let's Encrypt), `deploy/qrypta.service` (systemd), `deploy/caddy-override.conf`, `deploy/caddy.env.example`. `deploy/qrypta.caddy` is still used by `Caddyfile.local`. Viewer guide: `docs/setup.md` (Supabase + migrations 001–003, `keys:issuer`, tunnel, section 5 = local Caddy TLS check).
- `/api/health` → `phase: 8`; `poweredByHeader: false`; `Caddyfile.local` binds 127.0.0.1 / ::1 only.
- Tests: `tests/phase8.test.ts` (14) + `tests/phase8-adversarial.test.ts` (35); phase 6 alerts-route tests now send the operator token.

### What phase 9 delivered
- `npm run demo:reset -- [base url] [--yes]` (`scripts/demo-reset.ts`, logic `src/lib/demo/reset.ts` + `memoryDemoStore`, Supabase `reset-store.ts`, not server-only, imported only by the script). Dry run by default (counts only); `--yes` deletes fraud_alerts → verification_events → reissue_nonces → clears `superseded_by` → slips, then zeroes status list "1" (length kept, `next_index` 0) **last**, so a failure never un-revokes. PostgREST needs a filter on DELETE (`not(key, is, null)`). Prints restart step + wallet reset link `<base>/wallet?reset=demo` as a terminal QR. Always reset the wallet with the database (indexes restart at 0).
- `/wallet?reset=demo`: confirm screen (**Delete wallet** / **Keep it**), locked or unlocked, nothing deleted without the tap, query stripped; all delete paths share `deleteWallet()`.
- Sizes: `presentation/size.ts` (`QR_MAX_BYTES` 2,953, everything else measured). SlipCard always shows "Bound to" (key fingerprints) and "Seals: n of 2 · status #i", plus a collapsible "Sizes". ShareFlow shows "Presentation sent: N KB = X× …"; `SessionOutcome.presentationBytes` (verifier poll only) shown in VerifyResult.
- Tamper demo (§7.8 step 4): `slips/tamper.ts` `tamperTest` (flip one body byte / drop ML-DSA-65 / drop Ed25519; decision by `hybridVerify`), three buttons per issued slip on `/issuer`.
- `next.config.ts` `headers()`: `X-Frame-Options: DENY` + `frame-ancestors 'none'` on every route (also without Caddy).
- README "Who plays whom" (Supabase = neutral fraud-log operator, same project also holds bank tables; one process holds both key sets; shared member token) + Demo section. `docs/demo.md`: checklist, steps 0–7 with real labels (sum 4:45), timing sheet ×3, rate-limit budget, fallbacks, backup video plan. `/api/health` → `phase: 9`.
- Tests: `tests/phase9.test.ts` (17) + `tests/phase9-adversarial.test.ts` (49, includes the CLI against a fake PostgREST).

## Fixed decisions (do not relitigate)
- One Next.js project, API routes on the Node runtime (`export const runtime = "nodejs"`). No separate backend, no ORM, no Docker, no Python/ML service.
- Crypto: `@noble/curves` Ed25519 + `@noble/post-quantum` ML-DSA-65 (FIPS 204). SHA-256 / HMAC from `@noble/hashes`.
- Selective disclosure: hand-written salted-hash, SD-JWT style (~100 lines). No SD-JWT library.
- Revocation: bitstring status list, downloaded whole by verifiers (issuer never learns who checks what).
- Storage: Supabase (Postgres) via plain `@supabase/supabase-js`. Wallet data stays on the phone in IndexedDB (`idb-keyval`), encrypted.
- Transport: Cloudflare tunnel for the phone; quantum-safe TLS shown locally with Caddy (`Caddyfile.local`; Go 1.24+ build negotiates hybrid X25519MLKEM768 by default). No hosting: whoever clones the repo runs it locally.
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
- The slip never goes in the QR: ML-DSA-65 sig 3,309 B, pk 1,952 B; fixed overhead ≈ 8.7 KB; presentation ≈ 20 KB measured for the 2-slip demo (19,842 B) vs ~2,953 B max QR. Animated multi-part QR = optional offline fallback only.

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
src/app/api/issue | revoke | slips | status-list/[listId] | issuer/keys
src/app/api/reissue | reissue/challenge | income/refresh | issue/legacy (phase 7 demo seed)
src/app/api/sessions | sessions/[sessionId] (verifier poll) | fraud/events | fraud/alerts | health
src/app/api/bank/login | logout | session          mock bank login (session cookie for /api/issue)
src/app/v/[sessionId]/route.ts                      wallet ↔ verifier session (GET request, POST presentation)
src/lib/types/slip.ts        shared types (single source of truth)
src/lib/crypto/              canonical.ts, encoding.ts, hybrid.ts (double seal), classical.ts (legacy upgrade path only)
src/lib/sd/disclosure.ts     salted-hash disclosures
src/lib/status-list/         bitstring.ts (list), publish.ts (publisher, checker with timeout, pgBitPosition)
src/lib/slips/               issue.ts, income.ts, check.ts (client-side slip checks + fetchRevocation), registry.ts (+ memory store),
                             store.ts (Supabase, server-only), issue-handler.ts, revoke-handler.ts, income-refresh.ts, server.ts (globals)
src/lib/presentation/        build.ts (wallet), verify.ts (verifier), message.ts (holder-proof bytes), request.ts (parsers),
                             verifiers.ts (demo platforms), selection.ts (approval gate), session-store.ts, session-handler.ts, session-server.ts (server-only)
src/lib/http/                read-body.ts, rate-limit.ts, client-key.ts (TRUSTED_PROXY), bank-route.ts (server-only)
src/lib/wallet/              crypto.ts, storage.ts, keys.ts, passkey.ts, vault.ts (browser APIs; no server imports)
src/lib/bank/                session.ts, session-server.ts (server-only), demo-login.ts
src/lib/reissue/             message.ts (signed bytes), handler.ts (route logic), build.ts (wallet), nonces.ts (+ memory store), nonce-store.ts
                             (Supabase, server-only), policy.ts (cutoff), server.ts (globals, mock SMS; server-only)
src/lib/fraud/               rules.ts, geo.ts, fingerprint.ts, log.ts (store iface, memory, recordEvent), log-store.ts (Supabase, server-only),
                             retention.ts, recorder.ts (verifier side), handlers.ts (routes), server.ts (globals, key; server-only)
src/lib/demo/               reset.ts (demo reset logic + memory store), reset-store.ts (Supabase, script only)
src/lib/db/supabase.ts       public-key client; supabase-admin.ts = service role, server-only
src/lib/issuer/keys.ts       issuer secret keys, server-only; mock-workers.ts, mock-transactions.ts (server-only)
src/components/              RequestQr, QrScanner, SlipCard, DisclosurePicker, VerifyResult, IncomeChart, AlertList
supabase/migrations/         001 schema (slips, status_lists, reissue_nonces, verification_events, fraud_alerts); 002 revocation; 003 fraud
scripts/                     generate-issuer-keys.ts, demo-stacking.ts, demo-reset.ts, fraud-cleanup.ts, make-icons.mjs, check-tls.ts, check-caddy.ts
Caddyfile.local, Caddyfile   local HTTPS check (tls internal) / unused real-hostname version; both import deploy/qrypta.caddy
deploy/                      qrypta.caddy (shared snippet, used); qrypta.service, caddy-override.conf, caddy.env.example (unused, kept for reference)
tests/                       Vitest
```

## Data rules
- Never store raw Aadhaar, document images, names or claim values server-side. Only slip ids, hashes, status, pseudonymous log rows. One deliberate exception: `slips.covers_through` (income slip's last month, e.g. `2026-11`; a period like `expires_at`, never an amount or band).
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
- Open `/verify` on the **same tunnel host** as the phone's wallet: a QR built on `localhost` is unreachable from the phone (the page warns). A camera app opening the QR in a browser without the wallet (e.g. iOS Safari vs the installed PWA) only shows a hint: scan from inside the wallet.
- Chrome Safe Browsing flags `*.trycloudflare.com` wallet pages as "Dangerous site" (likely the bank login form with a prefilled password). A flagged page cannot use WebAuthn (error says "TLS certificate errors") or install as a PWA. Testing workaround: Safe Browsing → No protection, then back to Standard. Decided: keep the bank login form as it is (do not replace it with a one-tap button); there is no hosted domain (no-hosting decision), so demo phones may need the workaround.
- Presentation sessions live in server memory: restarting `next dev`/`next start` drops open QRs (the /verify page then shows "expired"; create a new one). Hot reload keeps them (`globalThis`).
- Migration 003 is applied on the live Supabase (safe to re-run). On a fresh database apply 001–003 in order; `FRAUD_LOG=memory` keeps the fraud log in process instead (lost on restart).
- `demo:stacking` makes 15 sessions + 15 presentations from one address: the 30/10 min limits allow two runs per 10 min (restart the server to reset). Each run issues a new slip, so runs do not add up.
- Every event that scores ≥ 70 writes its own alert row: after a stacking run, each further lender share in the hour adds another critical alert (expect repeats on `/operator` across rehearsals).
- Each `demo:stacking` run uses 15 of the 30 session creations and 15 of the 30 presentations per 10 min per address, plus 1 of Ravi's 10 `/api/issue` calls: more than one run per 10 min, or a run plus wallet/verify steps, can hit 429.
- Revoked replay fires only if the earlier checks pass (fixed order): a revoked slip that is also expired logs `expired`; one shown without its holder key logs `bad_holder_proof`.
- External members can claim any `verifierId` and category with the one shared token (demo limitation; README). This one process holds both the issuer keys and `FRAUD_FINGERPRINT_KEY` (it plays issuer and verifiers); the code boundary holds, the deployment does not separate them.
- The fraud score goes to the verifier only (poll outcome / `/operator`), never in the `/v/` response to the wallet.
- Route tests that hit `/v/` without `configureFraudBackend(memoryFraudStore())` get `fraud: {status: "unavailable"}` (no key / no Supabase in tests); the verdict is unaffected.
- The verifier must never trust echoed `sessionId`/`nonce`/`verifierId` or a sent slip id: verify.ts compares the echoes and signs-checks a message rebuilt from the session record.
- Route tests that hit `/v/` or the status list call `configureIssuerBackend(memoryIssuerStore())` first, or the status check goes to Supabase and fails closed as `revoked`.
- Rows issued before migration 002 have `worker_ref = null` (and no `covers_through`): they still verify, but no worker can revoke or refresh them (404). After applying 002, delete the wallet and get slips again.
- `/v/` does not download the status list over HTTP: it reads the in-process publisher, the same payload `GET /api/status-list/{id}` serves (this app is the only issuer). A separate verifier would fetch the URL instead.
- Two slips with the same `iat` second tie in `matchRequest` (newest first); a refresh in the same second as its issue would pick arbitrarily. Real refreshes are seconds apart.
- `LENDER_FY` is computed when `verifiers.ts` loads (server and browser each): across a month boundary on 1 April a stale /verify tab sends a list the server no longer accepts (400); reload the page.
- Route tests that hit `/v/` set `ISSUER_ID` / `ISSUER_*_SK` in `beforeAll` (vitest isolates modules per file, so `issuerKeys()`'s cache starts empty).
- Wallet data, passkey (RP ID) and the installed PWA are per origin: a new quick-tunnel URL = a new empty wallet. Keep one tunnel running through phone testing and the demo.
- Phase 7 demo start: an **empty** wallet → "Demo: add last year's classical-only slips" → Upgrade → then "Bank login & get slips" for the rest. Seeding after hybrid slips of the same types are held leaves two live hybrid slips per type (the older shows "superseded" in the wallet but the bank has not revoked it).
- `/api/issue/legacy` is a demo seed, not a production route; it uses 1 of Ravi's 10 `/api/issue` calls per 10 min.
- `REISSUE_CLASSICAL_CUTOFF` is read when the reissue globals are first built: restart the server after changing it.
- A refused upgrade before the nonce step (cutoff, seal, issuer, stale, registry state) leaves the nonce unused; one refused at a signature uses it up (fetch a new challenge).
- `TRUSTED_PROXY` must match what is in front: `caddy` behind `Caddyfile.local`, `cloudflare` with `npm run tunnel`, empty on plain localhost. Wrong/empty behind a proxy = every visitor shares one rate-limit bucket (429s for all). `caddy`/`cloudflare` are only safe while the app port is reachable through that proxy alone (`start:prod` binds 127.0.0.1; `next dev` binds 0.0.0.0, so the LAN could spoof `CF-Connecting-IP` in dev).
- `OPERATOR_TOKEN` unset = `/operator` and `GET /api/fraud/alerts` answer 503, in dev too. `demo:stacking` prints the alert only if `.env.local` has the server's `OPERATOR_TOKEN`; otherwise (401/503) it says "Alert raised; open /operator" (checked via the last lender's poll) and exits 0.
- IPv6 clients share one rate-limit bucket per /64; a full limiter table sends newcomers to one shared overflow bucket (a flood of fresh addresses can 429 other newcomers, never earlier visitors).
- Caddy: the global options block must be the first block, before `import deploy/qrypta.caddy` (`Caddyfile.local`). `import` paths resolve relative to the Caddyfile's folder (checked), so the systemd override can run from any cwd. Never add HSTS to the localhost site (it would pin http://localhost:3000 dev to https in that browser).
- Demo step 6: revoke the Age over 18 row whose `#N` matches the phone card, not the newest row: an upgraded slip keeps the legacy `issued_at` (~300 days back), so `/issuer`'s newest-first list puts prep slips above it. Prep on `/issuer` issues only Identity + Bank account.
- `npm run demo:reset --yes` without `--` is eaten by npm (dry run, fails safe): use `npm run demo:reset -- --yes`.
- With a 6-digit PIN, a copied IndexedDB can be brute-forced offline despite PBKDF2 600k; the passkey path has no such weakness. Non-extractable keys are safe from scripts, not from forensic access to the browser profile.

## Phase workflow
Each phase: a builder pass implements it, a tester pass runs everything independently, a reviewer pass checks it against the phase's "Done when" in docs/build-phases.md. Fix review findings, rerun checks, then commit and push.

Commits go directly to `main` on https://github.com/harsha160507/Qrypta, authored as `harsha160507`. No AI/tool attribution, no `Co-Authored-By` trailers, no generated-by lines in commits, PRs, code or docs.

## Commands

- `npm run dev`: dev server on http://localhost:3000
- `npm run tunnel`: Cloudflare quick tunnel (https) to the dev server, for phone testing
- `npm test`: Vitest
- `npm run build` / `npm start`: production build and server
- `npm run start:prod`: production server on 127.0.0.1:3000 only (behind `Caddyfile.local`; docs/setup.md section 5)
- `npm run check:tls -- <host> [--insecure]`: negotiated TLS group, PASS on X25519MLKEM768; `npm run check:caddy [-- <bin>]`: Caddy built with Go ≥ 1.24
- `npm run keys:issuer`: generate issuer keys (phase 1)
- `npm run demo:stacking [-- <base url>]`: loan-stacking demo against a running server (phase 6)
- `npm run demo:reset [-- <base url>] [--yes]`: reset Supabase to the demo start state (dry run without `--yes`) + wallet reset link
- `npm run fraud:cleanup`: delete fraud log rows older than 30 days
- `node scripts/make-icons.mjs`: regenerate placeholder PWA icons

## Checks

gstack:verify: npx tsc --noEmit
gstack:verify: npm test
gstack:verify: npx next build
