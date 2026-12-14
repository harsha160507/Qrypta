# Quantum-Safe Reusable KYC Wallet for Gig Workers

**Track:** FinTech, Fraud & Financial Security
**Pillars covered:**
- **Decentralized Identity** (main): reusable slips held by the worker, sharing one fact at a time.
- **Predictive Fraud / real-time monitoring** (main): fraud scoring on how slips get used across apps.
- **Cryptographic protection of identity credentials** (foundation): quantum-safe double seals, holder keys and transport. This protects identity credentials, not cryptocurrency, so we present it as the security base under the other two pillars rather than claiming the "Crypto Asset Protection" pillar outright.

---

## 1. Problem

India's gig workforce (delivery riders, drivers, home-service workers) signs up with many platforms: Swiggy, Zomato, Uber, Rapido, Urban Company, plus lending and insurance apps that target them. Every platform runs its own KYC. That causes four problems.

**Who this covers:** workers whose earnings reach a bank account, which includes app-based gig workers (platform payouts), freelancers and part-time or contract workers. Daily-wage and domestic workers who are mostly paid in cash are out of scope for now (see section 8).

1. **Repeated KYC.** The same worker uploads Aadhaar, PAN, licence and bank proof again and again. Each onboarding takes days and costs the platform money per check.
2. **Over-sharing.** A platform that only needs to know "this person is over 18 and has a valid licence" usually receives a full Aadhaar copy, date of birth, address and photo. Every copy sits in another company's database waiting to leak.
3. **Weak, forgeable proof.** Screenshots and PDFs are easy to edit. Fake KYC documents feed loan fraud and mule accounts.
4. **Signatures that will not last.** Today's digital signatures (RSA, ECDSA, Ed25519) can be broken by a large enough quantum computer. Identity records are long-lived, so anything signed today with classical crypto alone can be forged later. Standards bodies already published replacement algorithms in 2024 (NIST FIPS 203 and FIPS 204), and migration has to start now.

On top of this, once a credential exists, nobody watches **how it is used**. A stolen or rented identity can be shown to fifteen loan apps in one evening and nobody notices until the defaults pile up.

---

## 2. Solution

A **wallet of signed "slips"** that a worker gets once and reuses everywhere.

- A **trusted issuer** (the worker's bank, which may pull documents from DigiLocker during KYC) verifies the worker once and issues small signed slips, one fact per slip:
  - Identity verified (with masked Aadhaar, last 4 digits only)
  - Age over 18
  - **Income record for the financial year** (month by month, see below)
  - Bank account verified
  - City / PIN code
  - Driving licence valid
  - Background check passed
- Every slip carries the issuer, issue date, expiry date and a revocation entry.
- **The income slip follows the financial year, like the AIS.** The Income Tax Department's Annual Information Statement (AIS) covers 1 April to 31 March, and the income slip uses the same period. It lists the worker's income for each completed month from April up to last month. Checked on 13 December 2026, it shows April to November of FY 2026-27. Details:
  - **Only the bank issues it,** from its own official account statement and transaction records, for every worker, including app-based ones. Platforms do not issue income slips, so a worker's income proof does not depend on any one platform, and earnings from several platforms add up in one place.
  - **What counts as income:** credits the bank can trace to an earning source, such as platform payouts, salary or contract payments, and client payments. Transfers between the worker's own accounts, loan disbursals, refunds and cash deposits are left out.
  - **Bands by default, exact amounts on request:** each month carries both an income band (for example ₹20k to ₹25k) and the exact amount, as separate facts. The worker shares the bands by default and shares exact amounts only when a lender asks and the worker agrees.
  - **Refreshed every month:** after each month closes, the bank issues an updated slip with that month added and cancels the old one. On 1 April a new year's slip starts, and the full previous year's slip stays valid as a complete record.
- Every slip has a **double seal**: a classical signature (Ed25519) **and** a quantum-safe signature (ML-DSA-65). A slip is valid only if **both** seals check out. If either algorithm is ever broken, the other still protects it.
- The worker keeps slips in a **phone wallet** and shares **only the facts a platform asks for** by scanning the platform's QR code. The QR only carries a short link; the slip itself travels over the network to the platform, which checks both seals in milliseconds and never receives the raw documents. (A double-sealed slip is too big for one QR code, see 7.2.)
- All traffic between apps uses **quantum-safe TLS** (hybrid X25519 + ML-KEM-768 key exchange), so recorded traffic cannot be decrypted later.
- **Upgrade path:** slips already issued with classical signatures can be re-sealed with the double seal by the issuer **without redoing KYC**. The worker's wallet signs the upgrade request with its old key, the issuer checks that signature and its own old seal, and re-signs the same facts bound to the worker's new quantum-safe keys.
- **Fraud score (main pillar):** every verification creates a small log entry. A rules engine (with an optional simple model) scores those logs and raises alerts such as:
  - One slip shown at 15 lending apps within one hour (loan stacking or a rented identity)
  - A revoked or expired slip presented again
  - The same slip used from distant cities within minutes
  - A burst of new verifiers right after issuance

---

## 3. Tech stack (where it is used and why)

Built by one person, so the stack is **one Next.js project** that holds all three screens and the backend. The three screens live at `/issuer`, `/wallet` and `/verify` in the same app, and the backend is Next.js API routes in that same project. That means one codebase, one deploy, one database and one place to debug.

**Why TypeScript is still used (for a solo build):** the crypto libraries (`@noble/*`) are written in TypeScript and run unchanged in the browser (the wallet and verifier check seals on the phone) and on the server (the issuer signs). Using one language means one slip type definition is shared by the issuer, wallet and verifier, so a typo in a field name shows up as an error while you code, not as a mysterious failed check during the demo. Plain JavaScript would also work, but you would lose that safety net for no time saved.

| Piece | Where it is used | Why it is used there |
|---|---|---|
| **Next.js (App Router) + TypeScript** | The whole project: issuer portal, wallet, verifier and the backend routes | One framework for frontend and backend, so there is no separate server to build, connect and deploy. |
| **Next.js API routes** (Node.js runtime) | Backend: issue slips, publish the revocation list, accept verification logs, run fraud rules, re-seal old slips | Replaces a separate Fastify/Express server; issuer signing keys stay on the server side and never reach the browser. |
| **Tailwind CSS** (optionally shadcn/ui components) | All three screens | Fast to make clean forms, cards and a red/green verify screen without writing CSS files. |
| **PWA setup** (web manifest + service worker) | `/wallet` route | Lets the wallet install on a phone and open offline; no app-store work, one build for Android and iPhone. |
| **IndexedDB** (via the small `idb-keyval` helper) | Inside the wallet | Keeps slips on the worker's own phone, so there is no central store of identities to leak. Slips and the ML-DSA key are stored encrypted and unlocked by a passkey (see 7.1b). |
| **QR codes** (`qrcode` to show, `html5-qrcode` to scan) | Verifier shows a request QR, wallet scans it | The QR carries only a short one-time link (a session ID and nonce), well under QR limits. The slip itself is too large for one QR (see 7.2), so it is sent to the verifier's API over hybrid TLS. No round trip to the issuer. |
| **@noble/post-quantum** | ML-DSA-65 signing (issuer route) and checking (wallet and verifier) | Audited, pure TypeScript, no native build step; implements NIST FIPS 204. |
| **WebAuthn passkey + PRF extension** (raw WebAuthn API, `navigator.credentials`) | Wallet unlock | Fingerprint or face unlock gives the key that decrypts slips and the ML-DSA holder key, so a stolen phone alone is not enough (see 7.1b). |
| **@noble/curves** | Ed25519 signing and checking, the classical half of the double seal | Same author and style as the post-quantum library; small and audited. |
| **Salted-hash selective disclosure (SD-JWT style)**, written by hand | Slip format | Each fact is hashed with a random salt and the seal covers the hashes, so the worker reveals only chosen facts. About 100 lines of code; avoids depending on a library that may not support the double seal. |
| **Bitstring status list** | Revocation | One compressed list of bits; the verifier downloads all of it, so the issuer does not learn which slip is being checked. |
| **Supabase (hosted PostgreSQL) + `@supabase/supabase-js`** | Slip index, revocation list, verification logs, fraud alerts. In the demo it also plays the neutral fraud-log operator (see 7.5) | Free, nothing to install, has a table editor for checking data during the demo. The plain Supabase client is enough for four or five tables, so no ORM to set up. **No raw Aadhaar or document images are ever stored**, only slip IDs, hashes and status. |
| **Fraud rules in plain TypeScript** (one file) | Runs inside the verification-log API route | Explainable to judges, needs no training data, and runs in the same app. A small model is optional, see 7.4. |
| **Caddy** | Single reverse proxy in front of the Next.js app on one machine (laptop or small VPS) | Automatic HTTPS, and current Caddy builds (Go 1.24+) negotiate hybrid X25519MLKEM768 key exchange by default, so quantum-safe transport needs no custom code. One short Caddyfile. |
| **Deployment:** `next build && next start` behind Caddy | Demo | Two processes on one machine. No Docker or multi-service setup needed. |

**Things deliberately left out for a solo build:** separate apps per role, a separate backend framework, an ORM, Docker Compose and a separate ML service. Each one adds setup time without changing what the judges see.

---

## 4. What is novel

**What is not new:** quantum-safe credentials on their own are an active research and standards area, and several projects already sign identity data with ML-DSA (for example APEX e-KYC, QuantumSafeKYC and euro-factotum on GitHub; aadhaar-vc-dpdp does selective disclosure for Aadhaar without post-quantum crypto). We build on that work; we do not claim it.

**What is new, in order of importance:**

1. **Fraud scoring on how slips get used.** Identity wallets usually stop at "the signature is valid". We score the pattern of use across verifiers and flag loan stacking (one slip at many lenders in an hour), replay of revoked or superseded slips and failed-seal probing, while keeping the log pseudonymous and out of the issuer's hands (see 7.5). This is the most original part.
2. **Quantum-safe migration with no fresh KYC.** Re-issuing a credential is not new in itself: credential systems already support "refresh". What is new is using refresh as a **quantum-safe migration**. Banks have already verified hundreds of millions of people with classical signatures. Our issuer checks its own old signature and re-issues the same facts under the double seal in one step, with no new documents, no new video KYC and no new cost per person. We did not find this built in the projects above.

**Supporting choices (not claimed as new by themselves):**

3. **Built for gig workers.** Slip types match what gig and micro-lending platforms ask for (age, licence, background check, a month-by-month income record on the financial-year calendar, PIN code), not a generic identity card. The income record suits uneven gig earnings better than a single "income above X" figure.
4. **Double seal plus selective disclosure in one slip,** and quantum-safe key exchange on the wire, so the whole path is protected.

---

## 5. Why not just extend DigiLocker, CKYC or Account Aggregator

DigiLocker is a good **source** of truth, and our issuer can pull from it. It is not a good **base** to build this on, for these reasons.

1. **We cannot change it.** DigiLocker is run by the government (MeitY / NeGD). A hackathon builder, or a bank, cannot add new signature algorithms, new slip types or a fraud layer to it.
2. **It shares whole documents.** A DigiLocker share sends the full Aadhaar, licence or marksheet. Our slips share one fact, such as "over 18", and nothing else.
3. **Its signatures are classical only.** Documents are signed with today's public-key signatures, which are not quantum-safe. We add the second, quantum-safe seal.
4. **It is online and central.** Fetching a document goes through DigiLocker's servers, so the system is involved in each share. Our slips go straight from the worker's phone to the platform and are checked there, without calling the issuer, and revocation checks do not tell the issuer who is checking.
5. **It holds no gig-specific facts.** A month-by-month income record, background check and "bank account verified" are not standard DigiLocker documents. Banks and verification agencies can issue those as slips.
6. **No usage monitoring.** DigiLocker does not score how a document is being reused across lenders.

So DigiLocker stays an **input** (the issuer uses it during the one-time KYC). The wallet sits on top and works with other issuers too.

### 5.1 How this differs from CKYC and Account Aggregator

- **CKYC (Central KYC Records Registry, run by CERSAI)** already lets regulated lenders reuse KYC done elsewhere. But it is a lender-to-lender registry: it shares the full KYC record, gig platforms that are not regulated entities cannot use it, its records are not quantum-safe, and it does not watch how identities are reused. Our slips share single facts, carry quantum-safe seals, work for any verifier, and feed fraud scoring. For lenders the two fit together: CKYC covers record-keeping, the slip adds quick single-fact checks and a fraud signal.
- **Account Aggregator (AA)** already lets lenders pull a worker's bank data with consent, so it is the real alternative to our income slip today. The difference: an AA pull sends the lender the actual statement data for the consented period (every transaction), the bank's systems are involved in every fetch, and the requester has to be a regulated financial institution. The income slip shares only a band per month by default, is checked by the verifier without contacting the bank, and also works for gig platforms. Lenders that need full statements for larger loans will still use AA; the slip suits pre-screening, small-ticket loans and non-lender verifiers.

**Regulatory note:** RBI-regulated lenders must still keep KYC records under RBI's KYC directions, through their own process or CKYC. The slip does not replace that; it speeds up pre-screening, gives a verified month-by-month income view, and adds the fraud signal at the moment of application, which is where lenders lose money. Gig platforms that are not regulated entities can rely on slips alone. Storing only facts and hashes also fits the data-minimisation goal of India's DPDP Act, 2023.

---

## 6. Walkthrough, plain language (no jargon)

Meet **Ravi**, a delivery rider in Pune.

1. **Ravi visits his bank once.** The bank checks his Aadhaar, licence and account, just like normal.
2. **The bank gives him digital "slips".** Each slip says one thing, such as "Ravi is over 18" or "Ravi's licence is valid". Each slip has two stamps from the bank: an ordinary stamp and a new, extra-strong stamp that even future super-computers cannot fake. A slip only counts if both stamps are real.
3. **The slips live on Ravi's phone,** not on some company's server.
4. **Ravi signs up for a delivery app.** The app asks: "Are you over 18 and do you have a valid licence?" The app shows a QR code, Ravi scans it with his phone and taps "Share" on just those two slips. The app receives them, checks both stamps, and says "Verified" in a second. It never sees his Aadhaar number, address or date of birth.
5. **Ravi applies for a small loan in December.** The lender asks how much he has earned this year. Ravi's bank has already given him an income slip that lists each month from April to November, worked out from the money that came into his bank account from his delivery apps. By default the lender only sees a range for each month, such as "₹20,000 to ₹25,000", not the exact figure. If the lender asks for exact amounts, Ravi decides whether to share them. Next month the bank adds December automatically.
6. **Someone steals Ravi's slips** and tries to get loans from 15 apps in one hour. The system notices that the same slip is being shown everywhere at once and raises a red alert. The lenders see the warning before paying out.
7. **Ravi reports the theft.** The bank cancels the slip. If anyone shows it again, every app sees "cancelled" and another alert fires.
8. **Old slips get stronger for free.** If Ravi got slips last year with only the ordinary stamp, his phone asks the bank to upgrade them. The request is signed by his phone's old key, which proves it is really Ravi's wallet asking, and it names the new keys his phone will use from now on. The bank checks that, adds the extra-strong stamp, ties the new slips to the new keys and cancels the old ones, without making him do KYC again.

---

## 7. Walkthrough, technical

**Actors:** Issuer (the worker's bank; the only issuer of income slips), Holder (worker's wallet PWA), Verifier (gig platform or lender), Fraud rules (an API route in the same Next.js app).

### 7.1 Issuance
1. Issuer completes KYC through its existing process (optionally pulling documents from DigiLocker with the holder's consent).
2. Issuer builds a slip payload per claim, for example `{type: "AgeOver18", value: true}`. Each claim is wrapped as a disclosure `[salt, name, value]`, and only `SHA-256(disclosure)` goes into the signed body.
3. Signed body: `iss`, `sub` (holder's wallet public key), `iat`, `exp`, `status: {list, index}`, `_sd: [hashes]`, `alg: "Ed25519+ML-DSA-65"`.
4. Issuer signs the canonical body twice: `sig_classic = Ed25519.sign(body, sk_ed)` and `sig_pq = ML-DSA-65.sign(body, sk_mldsa)`. Both signatures ship with the slip.
5. Slip and disclosures are delivered to the wallet over Caddy with hybrid X25519MLKEM768 TLS and stored in IndexedDB.

### 7.1a The income slip
Issued only by the bank, from its own statement and transaction data. Example as issued on 1 December 2026 (checked on 13 December, it covers April to November):

```
type:          "IncomeRecordFY"
fy:            "2026-27"            // 1 Apr 2026 to 31 Mar 2027, same period as AIS
coversThrough: "2026-11"            // last completed month
account:       "XXXX4821"           // masked
disclosures (each one salted and hashed into _sd):
  month_2026-04_band:   "20k-25k"     month_2026-04_amount: 22340
  month_2026-05_band:   "15k-20k"     month_2026-05_amount: 18910
  ...                                 ...
  month_2026-11_band:   "25k-35k"     month_2026-11_amount: 27450
  fyToDate_band:        "1.5L-2L"
  monthsWithIncome:     8
```

- **Income rule:** credits the bank can attribute to an earning source (platform settlement payouts identified by payer account or UPI handle and narration, salary/contract credits, client transfers). Excluded: self-transfers, loan disbursals, refunds and reversals, and cash deposits (source cannot be verified).
- **Bands:** ₹5k wide up to ₹25k, then 25k-35k, 35k-50k, 50k+. Band and exact amount are separate disclosures, so the wallet shares bands by default and exact amounts only on the holder's approval.
- **Refresh:** a scheduled job after each month closes re-issues the slip with the new month, gives it a new status index and revokes the previous version, so only the latest slip verifies. Expiry is set to the end of the following month, so a stale slip fails on its own if a refresh is missed.
- **Year rollover:** on 1 April a new `fy` slip starts with no months. The previous year's slip is issued one last time with all twelve months (`coversThrough: "YYYY-03"`) and stays valid as a complete-year record, which lines up with that year's AIS and income tax return.
- **Limits:** the slip covers only accounts at that bank; a worker with two banks holds one income slip per bank, and the verifier can add them. The slip does not read AIS. Using the same period simply makes it easy for a lender to compare against AIS or an ITR.

### 7.1b Wallet key protection (stolen phone)
Slips and keys live in the browser's IndexedDB, not in phone hardware, so a stolen unlocked phone would otherwise give away both. Buildable protections:
- **Ed25519 half:** generated with WebCrypto as a **non-extractable** key, so script code can use it but cannot read or copy it out.
- **ML-DSA-65 half:** browsers do not offer ML-DSA in WebCrypto yet, so it lives in `@noble/post-quantum` and is stored **encrypted** in IndexedDB.
- **Unlock with a passkey:** the wallet registers a passkey (WebAuthn, unlocked by fingerprint or face). The **WebAuthn PRF extension** gives a secret only after the fingerprint check, and that secret decrypts the ML-DSA key and the slips. Where PRF is not supported, a PIN-derived key (PBKDF2) is the fallback. A thief with the phone but not the fingerprint or PIN gets encrypted data only.
- **Report and replace:** if the phone is lost, the worker logs in to the bank (normal bank login, no new KYC), the bank revokes every slip bound to the old holder keys, and re-issues them to a new wallet.
- **Honest limit:** this is software protection unlocked by hardware, not keys sealed inside the phone's secure chip. Phone secure chips do not offer ML-DSA keys to web apps today; a native app could move the classical half into the hardware keystore later.

### 7.2 Presentation (selective disclosure)
1. Verifier creates a session and shows a request QR holding only a short URL, e.g. `https://verifier.example/v/{sessionId}`. The session record on the verifier holds the required claims, a fresh `nonce` and the verifier ID.
2. Wallet scans the QR, fetches the request over hybrid TLS, and picks the matching disclosures and builds a presentation: slip body, both issuer signatures, chosen disclosures, plus a holder-binding proof that signs `nonce + verifierID` with the wallet's holder key (stops copy-and-replay). **The holder key is hybrid too: Ed25519 + ML-DSA-65, and the proof is valid only if both signatures verify,** so this link in the chain is as quantum-safe as the issuer's seal. The slip's `sub` field holds both public keys.
3. Wallet POSTs the presentation to `/v/{sessionId}`. When wallet and verifier are on the same phone (signing up inside a gig app), the request arrives as a deep link instead of a QR and the flow is the same.

**Why not put the slip in the QR:** an ML-DSA-65 signature alone is 3,309 bytes (and an ML-DSA-65 public key is 1,952 bytes if embedded). The largest QR code (version 40, low error correction) holds about 2,953 bytes of binary data. A presentation is far bigger than that:

| Part | Bytes |
|---|---|
| Issuer seal: ML-DSA-65 + Ed25519 signatures | 3,309 + 64 |
| Holder proof: ML-DSA-65 + Ed25519 signatures | 3,309 + 64 |
| Holder public keys in `sub`: ML-DSA-65 + Ed25519 | 1,952 + 32 |
| **Fixed crypto overhead** | **≈ 8.7 KB** |
| Slip body, `_sd` hashes (32 bytes each) and chosen disclosures | ≈ 0.5 to 2 KB (the full-year income slip is the largest) |
| **Total, raw** | **≈ 9 to 11 KB** |
| **Total, base64url-encoded as sent** | **≈ 12 to 15 KB** |

That is four to five times the capacity of the largest QR code, and a version-40 code is hard to scan from a phone screen anyway. Issuer public keys are fetched and cached by the verifier, never embedded.

**Offline fallback (not in the main demo):** an animated multi-part QR (the payload split into roughly 20 to 25 frames of ~600 bytes each, cycled on screen and reassembled by the scanner) works with no network. It is slower and fussier to scan, so it is kept only as an option for places with no signal.

### 7.3 Verification
1. Fetch issuer public keys (cached) and check **both** `Ed25519.verify` and `ML-DSA-65.verify`. Reject if either fails.
2. Hash each disclosure and confirm it appears in `_sd`.
3. Check `exp`, the nonce, and **both** holder-binding signatures (Ed25519 and ML-DSA-65) against the keys in `sub`.
4. Download the issuer's bitstring status list (cached, compressed) and check the bit at `status.index`.
5. Post a verification event to the fraud service: `{slipFingerprint, verifierId, verifierCategory, result, geoHint, geoSource, timestamp}`. `slipFingerprint` is a keyed hash of the slip ID, so the log holds no personal data (details in 7.5).

### 7.4 Fraud-score layer
Runs on each new event and on a sliding window over the log in Postgres.

| Rule | Logic | Score |
|---|---|---|
| Loan stacking | same `slipFingerprint` at ≥ 5 distinct `lending` verifiers in 60 min (15 = critical) | +40 / +80 |
| Revoked replay | presentation of a slip whose status bit is set | +100 (block) |
| Impossible travel (supporting) | same slip, two `geoHint` cities > 300 km apart within 30 min; weighted by `geoSource` | +10 (IP) to +30 (verifier site / device GPS) |
| Network masking | presentation from a known VPN, proxy or data-centre IP range | +15 |
| Fresh-slip burst | ≥ 3 verifiers within 10 min of issuance | +20 |
| Failed-seal probing | repeated failed verifications for one fingerprint | +30 |

Score ≥ 70 shows a red alert on the verifier screen and on the fraud log operator's dashboard. Optional stretch goal: a logistic regression trained on synthetic logs, run in the same TypeScript route (a few lines of math, no Python service), adds a score next to the rules. The rules stay as the explainable baseline, and the demo works without the model.

**Location is a weak signal on purpose.** A location taken from the IP address is easy to fake with a VPN, so the rules do not depend on it. `geoSource` records where the location came from, strongest first: the verifier's own registered site for in-person checks (a delivery hub or loan branch), the phone's GPS shared with the worker's permission (also spoofable, but harder), then IP city. Impossible travel only adds a small score, and VPN use is flagged as its own signal. The main rules (stacking, revoked replay, probing) need no location at all.

**Privacy trade-off:** linking events per slip is what makes fraud detection possible, and it is also a form of tracking. Section 7.5 explains how it is limited.

### 7.5 The shared fraud log: who runs it, what it stores, why not the issuer

A shared usage log looks odd next to "decentralized identity", so this is the answer to have ready.

**Who runs it.** The verifiers, not the issuer. In a real rollout it would be run by a neutral body that the lenders and gig platforms already trust to share fraud signals, such as an industry association or a self-regulatory organisation, the same way lenders already share data through credit bureaus. Membership is opt-in. **In the demo, our Supabase database plays that operator role,** and the README says so plainly.

**What it stores.** One row per verification and nothing else:
- `slipFingerprint` = HMAC-SHA-256 of the slip ID under a key that only member verifiers hold. The operator never sees the slip ID, and the issuer cannot compute the fingerprint.
- verifier ID and category (lending, delivery, ride-hailing, ...)
- timestamp, result (valid / failed seal / revoked / expired)
- a coarse city hint and where it came from (verifier site, device GPS or IP), for the supporting impossible-travel rule

No name, no Aadhaar digits, no claim values (age, income, licence) and no document images. Rows are deleted after a short window (for example 30 days), because the rules only look at hours and days.

**Why it cannot be the issuer.** The point of the wallet is that the bank which issued a slip does not find out where the worker uses it. If verifiers reported to the issuer, the bank would learn every app the worker joined and every lender they approached. That "phone home" problem is exactly what decentralized identity is designed to avoid, and it is also why revocation uses a downloadable status list. Keeping the log with the verifiers, under a key the issuer does not have, keeps that separation. Issuers only take part in one direction: they revoke, and verifiers see it.

**Lighter option.** A single verifier can run the same rules on its own logs with no sharing at all. That still catches revoked-slip replay, failed-seal probing and repeat attempts at that one lender, but it cannot see cross-lender stacking. Shared logging is what adds the stacking signal, so the design treats it as an opt-in layer on top of local rules.

**The fingerprint adds little new tracking.** With SD-JWT-style slips, every verifier already receives the same issuer signatures and the same list of hashes each time a slip is shown, so verifiers who compared notes could link one slip across apps even without our log. The keyed fingerprint makes that existing linkability usable for fraud detection, under rules (opt-in, short retention, no claim values) instead of informal sharing. It does not create a new kind of tracking.

**Honest limit:** to remove linkability altogether, the issuer could hand out a batch of single-use copies of each slip (each with its own salts and signatures), or use privacy-preserving signature schemes. Both would also break the fingerprint that fraud scoring relies on, so a privacy-preserving rate-limit check would be needed instead. We list this as future work.

### 7.6 Revocation
Issuer flips the slip's bit in the status list and republishes it. Next verifier download sees it; any later presentation triggers "Revoked replay".

### 7.7 Upgrade of old slips (`/reissue`)
The upgrade request is signed by the **old holder key**, in the same way as the holder-binding proof, and it carries the **new** holder keys so the issuer can bind the new slip to them.

1. Wallet generates the new hybrid holder key pair (Ed25519 + ML-DSA-65, see 7.1b) if it does not already have one.
2. Wallet fetches a one-time challenge: `GET /reissue/challenge` returns `{nonce, expiresAt}` (valid for a few minutes, single use).
3. Wallet builds the request body:
   ```
   { oldSlip:       <old slip body + issuer's old signature>,
     newHolderKeys: { ed25519: <pk>, mldsa65: <pk> },
     nonce, issuerId, timestamp }
   ```
4. **Old key signs over the new keys:** `sig_old = sign(oldHolderKey, hash(body))`. The body includes `newHolderKeys`, so nobody can swap in different keys without breaking the signature. If the old slip was already bound to a hybrid key, both old signatures are required.
5. **New keys prove possession:** the wallet also signs the same body with both new keys (`sig_new_ed`, `sig_new_pq`), so the issuer never binds a slip to keys the requester does not hold.
6. Wallet sends `POST /reissue` with `{body, sig_old, sig_new_ed, sig_new_pq}`.
7. Issuer checks, in order: its own old seal on `oldSlip`; the slip is not revoked and has not already been upgraded; the nonce is fresh and unused; `sig_old` verifies against the holder key in the old slip's `sub`; both new-key signatures verify.
8. Issuer re-signs the same claims with Ed25519 + ML-DSA-65, sets `sub` to `newHolderKeys`, gives a new status index, revokes the old slip and sends the worker a notice through the bank's usual channel (SMS or app). No new KYC step.

**Limit when the old slip was bound to Ed25519 only.** The upgrade is then authorised by a classical signature. A future attacker with a large quantum computer could work out the old Ed25519 private key from its public key, which sits in the old slip that every verifier has seen, and request an upgrade that binds Ravi's slip to the attacker's keys. That risk is contained by:
- **Doing the migration now, before such computers exist.** The old classical key is trusted only during a migration window.
- **A cutoff date.** After it, the issuer refuses classical-only `/reissue` requests. Late upgraders go through bank login with the bank's normal strong authentication (still no new KYC), and the new keys are bound that way.
- **One upgrade per slip.** The first successful upgrade revokes the old slip, so any later request for it fails, and the honest holder will have upgraded already.
- **Notice to the worker** on every upgrade, so an upgrade they did not ask for is reported and revoked quickly.

### 7.8 Demo script (about 5 minutes)
Open with the top claim (fraud scoring), then the second (quantum-safe migration).

0. **20-second hook, "watch a stolen identity get caught":** with slips prepared before the demo, run the script that shows one stolen slip at 15 mock lending apps in a minute. The stacking alert lights up on the operator dashboard. Say "here's how it works" and move on; step 5 explains it.
1. **Re-seal without KYC:** start with an old classical-only slip in Ravi's wallet. Tap "Upgrade": the wallet creates new hybrid holder keys, signs the `/reissue` request with the old key over the new keys, and the issuer re-seals the slip bound to the new keys in one step, with no documents asked for. Show the slip viewer before and after (two seals, new holder keys, old slip now revoked). Optional 15 seconds: send the same request with different new keys swapped in; it is rejected because the old key's signature no longer matches.
2. **Share one fact:** the delivery app (laptop) shows a request QR. Ravi's phone scans it and shares "age over 18 + licence valid". Green check; show that no other data arrived. Mention that the QR only holds a link, because a presentation of two slips is about 20 KB as sent (measured; shown by the slip viewer) and too big for any QR.
3. **Income record:** a mock lender requests the FY 2026-27 income slip. Ravi shares month bands for April to November (the demo date decides the last month); the lender sees a month-by-month bar view. The lender then asks for exact amounts, and Ravi approves on his phone.
4. **Tampering fails:** change one byte of the slip, then drop either seal; both are rejected.
5. **Fraud catch, explained:** return to the hook. Show the rule that fired (same fingerprint at 15 lending verifiers in 60 minutes) and a log row: only a hash, verifier, time, result and location source. No name, no claim values.
6. **Revoked replay:** revoke the slip and present it again; "Revoked replay" alert. Then present last month's superseded income slip: it fails too, showing that only the latest monthly version is valid.
7. **Quantum-safe transport:** in the browser's DevTools Security panel, show the connection uses X25519MLKEM768.

---

## 8. Future areas to explore

- **Daily-wage and domestic workers.** Most are paid in cash, so a bank statement does not show their real income, and the bank-issued income slip does not work for them. Possible routes to explore later: employer- or contractor-signed wage slips, attendance-based records from labour registration schemes (for example e-Shram), or a slow build-up of history as more wages move to UPI.
- **Income across several banks** combined into one slip: the bank could pull the worker's other accounts through Account Aggregator, with consent, and still share only monthly bands onward.
- **Unlinkable fraud checks** (see the honest limit in 7.5).
