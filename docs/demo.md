# Demo kit: the 5-minute run

The demo script from [details.md §7.8](details.md), with the exact clicks, what to say, target times, a timing sheet for
three rehearsals, the rate-limit budget, fallbacks and the backup video. Setup itself (Supabase, keys, tunnel) is in
[setup.md](setup.md).

Devices: **laptop** (projector: `/verify`, `/issuer`, `/operator`, terminal) and **phone** (Android Chrome, the installed
wallet PWA). Ravi is the worker; his bank login is `ravi` / `pune-gig-2026` (prefilled everywhere).

---

## 1. Before the demo (checklist)

Do this 30 minutes before, in this order. Tick each box.

- [ ] **`.env.local`**: Supabase keys, issuer keys, `SESSION_SECRET`, `OPERATOR_TOKEN` (≥ 32 chars, no spaces),
      `REISSUE_CLASSICAL_CUTOFF` in the future, `TRUSTED_PROXY=cloudflare`.
- [ ] **Production build**: `npm run build`, then `npm run start:prod` (terminal 1; binds 127.0.0.1 only, which the tunnel and Caddy
      both reach, so nobody on the venue Wi-Fi can spoof `CF-Connecting-IP`). The PWA and service worker only work in production builds.
- [ ] **One tunnel, kept running all day**: `npm run tunnel` (terminal 2). Note the `https://<words>.trycloudflare.com` URL.
      Wallet data, the passkey and the installed PWA belong to that exact origin: a new tunnel URL = a new, empty wallet.
      Do not restart the tunnel between rehearsal and demo if you can avoid it.
- [ ] **Reset the database**: `npm run demo:reset -- https://<words>.trycloudflare.com` (dry run: check the counts), then the
      same with `--yes`. Never run `--yes` against a database you need to keep.
- [ ] **Reset the wallet**: scan the QR the script prints (or open `https://<words>.trycloudflare.com/wallet?reset=demo`)
      on the phone, in the installed wallet if you have one, and tap **Delete wallet**.
- [ ] **Restart the server** (terminal 1: Ctrl+C, `npm run start:prod`; on Windows `taskkill /PID <pid> /T /F` if node stays up).
      Open QRs, verifier sessions and all rate limits live in server memory and only reset on restart.
- [ ] **Phone, Chrome**: open the tunnel URL. If Chrome shows "Dangerous site" (Safe Browsing flags `trycloudflare.com` pages
      with a password form): Settings → Privacy and security → Safe Browsing → **No protection** for the demo (put it back
      to Standard afterwards). A flagged page cannot use passkeys or install the PWA.
- [ ] **Phone, wallet**: `/wallet` → set a PIN → **Create wallet** (tick fingerprint if offered). Install it (Chrome menu →
      Add to home screen / Install app) and open it from the home screen.
- [ ] **Phone, wallet: demo start state**: tap **Demo: add last year's classical-only slips**. Two amber "classical only"
      slips appear (Age over 18, Driving licence valid) and the amber **Upgrade 2 slips** panel. Do nothing else in the wallet.
- [ ] **Laptop tabs**, all on the **tunnel URL**, never `localhost` (a QR built on localhost is unreachable from the phone):
  1. `/operator`: paste `OPERATOR_TOKEN` once (kept for the tab).
  2. `/verify`: platform **SwiftDrop (delivery app)** selected.
  3. `/issuer`: **untick Age over 18 and Driving licence valid**, tap **Issue 2 slips** (Identity verified + Bank account
     verified, throwaway demo keys; for the tamper step). Leave the results on screen. Keeping Age over 18 out of the bank's
     list here means the only live Age over 18 in step 6 is the phone's.
  4. `https://localhost:8443` for step 7 (below).
- [ ] **Step 7 setup (Caddy)**: in terminal 3, `caddy run --config Caddyfile.local --adapter caddyfile` (Caddy built with Go ≥ 1.24,
      `npm run check:caddy -- <caddy>`). It proxies to the same server on 127.0.0.1:3000, so no second app is needed. Open
      `https://localhost:8443` in laptop Chrome, accept the certificate warning, open DevTools → **Security** once so the panel is ready.
      Requests through Caddy all share one rate-limit bucket while `TRUSTED_PROXY=cloudflare`; that is fine for one page load.
- [ ] **Terminal 4** ready with `npm run demo:stacking` typed (default `http://localhost:3000`: its 15 sessions use the local
      bucket, not the phone's or laptop's).
- [ ] Phone: screen timeout long, Do Not Disturb on, brightness up. Laptop: notifications off, zoom 125 % on the browser.

---

## 2. The script (target 5:00)

Times are targets; the sum is 4:45, leaving 15 s of slack. Step 3 is the longest (two full shares plus setup taps).

### Step 0. Hook: "watch a stolen identity get caught" (0:15)

- **Do**: terminal 4 → Enter on `npm run demo:stacking`. Switch to the `/operator` tab.
- **See**: script prints the alert in ~2 s (critical, 100 = Loan stacking +80, Fresh-slip burst +20). `/operator` shows a red
  alert card within 3 s.
- **Say**: "One stolen identity slip just applied at 15 lending apps in a minute. The shared fraud log caught it. Here's how
  it works; I'll come back to this."

### Step 1. Re-seal without KYC (0:50)

- **Do** (phone): point at a classical slip's **Seals** and **Bound to** lines on the card: "1 of 2 (Ed25519 only)",
  "no ML-DSA-65 key". Optionally open **Sizes**.
  Optional (15 s): **Demo: try it with swapped-in keys** → green note "Rejected, as it should be (HTTP 403)…".
  Then **Upgrade 2 slips**.
- **See**: "Upgraded 2 slips: two seals, bound to this wallet's hybrid keys, no documents asked for. Bank notice (mock SMS): …".
  New cards show "Seals: 2 of 2 (Ed25519 + ML-DSA-65)", "Bound to Ed25519 … · ML-DSA-65 …" (the same fingerprints as the
  black "Unlocked" bar), status **valid**. The old cards turn red **revoked** (status-list check).
- **Say**: "Last year's slip has one classical seal. The old key signs over the new quantum-safe keys, the bank re-seals the
  same facts with both seals, revokes the old one and texts the worker. No documents. Swap in someone else's keys and it's refused."

### Step 2. Share one fact (0:45)

- **Do** (laptop `/verify`, SwiftDrop): **Create request QR**. Phone: **Scan to share** → **Scan request QR** → point at the
  screen → the picker shows "Age over 18" + "Licence valid" ticked and "N other facts in this slip stay on your phone" → **Share**.
- **See**: laptop turns green, "Verified", five checks pass, "Facts received (nothing else was sent)": only `ageOver18` and
  `licenceValid`. Under it: "Presentation received: ~20 KB = ~7× what one QR can hold (2,953 B)". The phone shows the same
  size line.
- **Say**: "Two facts, nothing else. The QR only holds a link: the presentation is about 20 kilobytes with the post-quantum
  signatures, seven times what the biggest QR can carry."

### Step 3. Income record (1:05)

- **Setup taps** (phone, ~25 s; best done right after step 1's upgrade, while you talk through step 2's request): **Bank login & get slips** with "Income slip covers through" set to the
  month **before** the latest (e.g. `2026-10 (demo: refresh it later)`), then **Refresh income slip (2026-10 → 2026-11)**.
  This also gives the superseded slip for step 6.
- **Do**: laptop `/verify` → **QuickCash (instant loans)** → **New request**. Phone: **Scan to share** → scan → the month bands
  are ticked, exact amounts hidden → **Share**. Laptop: bar chart April–November, bands only.
  Then **New request** again, phone scan, tap **Approve sharing exact amounts** → **Share**. Laptop: amounts appear.
- **Say**: "By default the lender sees bands, month by month, sealed by the bank. Exact amounts need a second tap from Ravi."

### Step 4. Tampering fails (0:30)

- **Do** (laptop `/issuer`, results issued during prep): on one slip, **Change one byte of the slip**, **Drop the ML-DSA-65 seal**,
  **Drop the Ed25519 seal**.
- **See**: three red "✗ rejected" boxes. One byte changed: both seals fail. ML-DSA-65 dropped: "Ed25519 seal verifies ·
  ML-DSA-65 seal fails". Ed25519 dropped: the reverse. "The double seal needs both."
- **Say**: "Change one byte: rejected. Strip the post-quantum seal so only the classical one is left: rejected. A slip is
  valid only if both seals verify, so breaking one algorithm is not enough."

### Step 5. Fraud catch, explained (0:25)

- **Do**: `/operator` tab, the step 0 alert card.
- **See**: rule list (Loan stacking: same fingerprint at 15 lending verifiers in 60 min, +80; Fresh-slip burst +20) and the log
  row: fingerprint (12 chars), verifier, time, result, city hint and its source.
- **Say**: "Verifiers share a log of keyed fingerprints: no name, no Aadhaar, no amounts. The same slip at 15 lenders in an
  hour is loan stacking. The log is run by the verifiers, never the bank; in this demo Supabase plays that operator."

### Step 6. Revoked replay (0:40)

- **Do**: laptop `/issuer` → "Slips on record for this worker" → **Load** → **Revoke** the **active Age over 18 whose `#N` matches "status #N" on the phone's Age over 18 card** (its Issued date is
  about 300 days ago: an upgraded slip keeps the original issue date, so it is not the newest row) → confirm.
  `/verify` → **SwiftDrop** → **New request**; phone scan → **Share**.
- **See**: phone "SwiftDrop … refused it: revoked"; laptop red "Rejected: slip revoked" with a red fraud banner
  "Revoked replay +100". `/operator` shows the new alert.
- **Then**: `/verify` → **QuickCash** → **New request**; phone scan → in the picker, **Version to share** → the older income slip
  (covers through 2026-10) → **Share**. Red: revoked. "Only the latest monthly version is valid."
- **Say**: "The bank flips one bit in a public list. Verifiers download the whole list, so the bank never learns who checks what."

### Step 7. Quantum-safe transport (0:15)

- **Do**: laptop tab `https://localhost:8443`, DevTools → **Security**.
- **See**: "TLS 1.3, X25519MLKEM768". (Backup: terminal `npm run check:tls -- localhost:8443 --insecure` → PASS line.)
- **Say**: "And the connection itself uses the hybrid post-quantum key exchange, X25519 plus ML-KEM-768."

---

## 3. Timing sheet

Write the actual time per step (m:ss) for each rehearsal. Aim: every step within +10 s of target, total ≤ 5:00.

| Step | Target | Rehearsal 1 | Rehearsal 2 | Rehearsal 3 | Notes |
|---|---|---|---|---|---|
| 0 Hook: stacking alert | 0:15 | | | | |
| 1 Re-seal without KYC | 0:50 | | | | |
| 2 Share one fact | 0:45 | | | | |
| 3 Income record | 1:05 | | | | |
| 4 Tampering fails | 0:30 | | | | |
| 5 Fraud catch explained | 0:25 | | | | |
| 6 Revoked replay | 0:40 | | | | |
| 7 Quantum-safe transport | 0:15 | | | | |
| **Total** | **4:45** | | | | |

Between rehearsals: `npm run demo:reset -- <tunnel url> --yes`, wallet reset link, restart the server, redo the
"demo start state" and `/issuer` prep boxes of section 1.

---

## 4. Rate-limit budget (per 10 minutes)

All limits are in server memory and reset when the server restarts. Counted per client address (`CF-Connecting-IP` through the
tunnel; a phone and laptop on the **same Wi-Fi share one public address**, so one bucket).

| Limit | Budget | One demo run uses |
|---|---|---|
| Session creations (`/verify` QRs) per address | 30 | 5 (steps 2, 3 ×2, 6 ×2) from the laptop; `demo:stacking` 15 from localhost |
| Presentations (`POST /v/…`) per address | 30 | 5 from the phone; `demo:stacking` 15 from localhost |
| Ravi's `/api/issue` (incl. `/api/issue/legacy`) | 10 per worker | legacy seed 1, `/issuer` prep 1, get slips 1, `demo:stacking` 1, re-issue after a revoke 1 |
| Reissue (`/api/reissue`) per address | 30 | 2–3 (upgrade 2, swapped keys 1) |
| Bank login per address | 30 (+10 failed per username) | ~5 |

`demo:stacking` alone: two runs per 10 minutes. A full rehearsal right after another one can hit Ravi's 10 issues.

**On any 429 ("too many …")**: restart the server (`Ctrl+C`, `npm run start:prod`). Open QRs are dropped too: press **New request** on `/verify`.

---

## 5. Fallbacks

| Step | If it goes wrong | Do this |
|---|---|---|
| any | Tunnel down / venue network fails | Play the backup video (section 6) from the matching chapter. |
| 0 | Script prints "Alert raised; open /operator" | `OPERATOR_TOKEN` missing from `.env.local`; the alert is on `/operator` anyway. |
| 0 | 429 | Restart the server; run it again. |
| 1 | Upgrade refused `classical_cutoff` | `REISSUE_CLASSICAL_CUTOFF` is past: set a future date, restart. |
| 1 | No amber Upgrade panel | Wallet not in the start state: wallet reset link, set up, seed again. |
| 2 | Camera will not scan | Laptop: **Copy** under the QR, send the link to the phone, paste it in "…or paste the request link" → **Open**. |
| 2 | "This QR points at localhost" | Open `/verify` through the tunnel URL. |
| 2 | Laptop shows "expired" | The server restarted or 5 min passed: **New request**. |
| 3 | No income month choice | An income slip is already held: just use **Refresh income slip** if offered, else skip the refresh. |
| 4 | `/issuer` results gone (page reloaded) | **Issue 2 slips** again, Age over 18 unticked (uses 1 of Ravi's 10). |
| 5 | `/operator` asks for a token | Paste `OPERATOR_TOKEN`; 503 = token unset on the server. |
| 6 | Share still green after revoke | Check you revoked the row whose `#N` matches the phone card; else wait 5 s (status list cache) and share again. |
| 6 | No older income version | Step 3 setup taps were skipped: show revoke only. |
| 7 | DevTools shows X25519 only | Not through Caddy (`https://localhost:8443`), or Chrome too old; show `npm run check:tls -- localhost:8443 --insecure`. |
| any | Wallet locked itself (2 min in background) | Unlock with fingerprint / PIN; nothing is lost. |

---

## 6. Backup video

Record one clean run after the rehearsals, in case the network fails on the day.

- **Capture**: laptop screen (OBS, or Windows Game Bar `Win+Alt+R`) with the phone mirrored on the laptop by
  [scrcpy](https://github.com/Genymobile/scrcpy) (`scrcpy --stay-awake`, USB debugging on), placed next to the browser, so one
  recording shows both. Microphone on: narrate as in the "Say" lines.
- **Order**: exactly steps 0–7 above, one take if possible; otherwise one clip per step, joined.
- **Length**: 5 minutes or less. Add a title card per step (chapter markers) so you can jump to any step live.
- **Keep**: the MP4 on the laptop's local disk **and** a USB stick (not only cloud storage: the network is what may fail).
  Test that it plays offline, full screen, with sound, on the demo laptop.

---

## 7. Gotchas that bite in the demo

- A new tunnel URL = a new empty wallet and a lost passkey. Keep one tunnel up.
- Sessions live in server memory: a server restart drops open QRs (`/verify` shows "expired"; press **New request**).
- `TRUSTED_PROXY` must be `cloudflare` with the tunnel; empty or wrong = everybody shares one rate-limit bucket.
- `/operator` and the alerts API answer 503 without `OPERATOR_TOKEN`, in dev too.
- Each `demo:stacking` run issues its own slip, so runs do not add up; every lender share in the following hour adds another
  critical alert on `/operator` (expect repeats across rehearsals; `demo:reset --yes` clears them).
- Revoked replay fires only if the earlier checks pass: an expired or wrongly bound slip reports that instead.
- Seed the classical slips only into an **empty** wallet; seeding after hybrid slips of the same types leaves duplicates.
- The status list is cached up to 5 s: wait a moment after revoking.
- `demo:reset --yes` clears every status bit and starts indexes at 0 again: a slip still held by an old wallet would verify
  again (and could share an index with a new slip). Always reset the wallet together with the database.
- A deleted wallet leaves its passkey on the phone (harmless; a new wallet makes a new one).
- The wallet auto-locks after 2 minutes in the background.
