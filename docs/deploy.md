# Deploy (phase 8)

The demo runs `next build && next start` on a Linux VPS, behind Caddy, on your own domain.
Caddy gets a Let's Encrypt certificate and, when built with Go 1.24 or later, negotiates the
hybrid post-quantum key exchange **X25519MLKEM768** with Chrome (demo step 7).

```
phone / laptop ──https (X25519MLKEM768)──> Caddy :443 ──http──> next start 127.0.0.1:3000 ──> Supabase
```

Files used here:

| File | What it is |
|---|---|
| [Caddyfile](../Caddyfile) | Production site: `{$QRYPTA_HOST}`, automatic HTTPS, HSTS |
| [deploy/qrypta.caddy](../deploy/qrypta.caddy) | Shared snippet: headers, compression, `reverse_proxy 127.0.0.1:3000` |
| [Caddyfile.local](../Caddyfile.local) | Local smoke test on `https://localhost:8443` with `tls internal` |
| [deploy/qrypta.service](../deploy/qrypta.service) | systemd unit for the app |
| [deploy/caddy-override.conf](../deploy/caddy-override.conf) | systemd drop-in for the packaged Caddy |
| [deploy/caddy.env.example](../deploy/caddy.env.example) | `QRYPTA_HOST` for Caddy |
| `scripts/check-tls.ts`, `scripts/check-caddy.ts` | `npm run check:tls`, `npm run check:caddy` |

## 0. Local smoke test (no domain needed)

Do this on the laptop first; it checks the whole chain except Let's Encrypt.

1. A Caddy built with Go 1.24+: either the [official download](https://caddyserver.com/download), or with Go installed
   `go install github.com/caddyserver/caddy/v2/cmd/caddy@latest` (the binary lands in `$(go env GOPATH)/bin`; do not commit it).
2. `npm run check:caddy -- <path to caddy>`: must print `PASS: Go >= 1.24`.
3. `npm run build`, then `npm run start:prod` (Next on 127.0.0.1:3000 only).
4. In another terminal, from the project folder: `caddy run --config Caddyfile.local --adapter caddyfile`.
5. `npm run check:tls -- localhost:8443 --insecure` must end with `PASS: hybrid post-quantum key exchange X25519MLKEM768 negotiated.`
   (`--insecure` because `tls internal` uses Caddy's own CA; or pass `--ca` with Caddy's `root.crt`.)
6. `curl -k https://localhost:8443/api/health` → `{"ok":true,...}`; `curl -kI https://localhost:8443/` shows the security headers, no `Server` or `Via`, and no `alt-svc` (HTTP/3 is off).
7. Stop both. On Windows stop servers by PID tree: `taskkill /PID <pid> /T /F` (Ctrl+C may leave the node child running).

## 1. What you need

- A VPS with a public IPv4 (IPv6 optional), Ubuntu 24.04 or Debian 12, 1 GB RAM or more (the build needs about 1 GB; add swap on a 512 MB box), SSH access with sudo.
- A domain (or subdomain) you control, e.g. `qrypta.example.com`. Below: `HOST`.
- The live Supabase project with migrations 001, 002 and 003 already applied (they are). Nothing to migrate for phase 8.
- Your `.env.local` values from the laptop (Supabase, issuer keys, `FRAUD_FINGERPRINT_KEY`, `SESSION_SECRET`, ...). Keep the **same issuer keys**: slips already issued stay verifiable.

## 2. DNS

At your DNS provider add `A HOST → <VPS IPv4>` (and `AAAA HOST → <VPS IPv6>` only if the VPS really has working IPv6; a wrong AAAA record breaks certificate issuance and phones on IPv6).
If the domain is on Cloudflare, set the record to **DNS only** (grey cloud): a proxied record would terminate TLS at Cloudflare, and DevTools would show Cloudflare's key exchange, not Caddy's.
Check: `dig +short HOST` (or `nslookup HOST`) returns the VPS address.

## 3. Firewall: 22, 80, 443 only

```
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp      # Let's Encrypt HTTP challenge + redirect to https
sudo ufw allow 443/tcp     # https
sudo ufw enable
```

Keep 443/udp closed: the Caddyfile serves HTTP/1.1 and HTTP/2 over TCP only (`servers { protocols h1 h2 }`, no HTTP/3), so Chrome always makes the TCP TLS 1.3 handshake that demo step 7 shows. Port 3000 stays closed. The app also binds to 127.0.0.1 only (`npm run start:prod`), so it is unreachable from outside even without a firewall. This matters: the app trusts the client address in `X-Forwarded-For` (rate limits), which is only safe when Caddy is the only way in. Also check the VPS provider's own firewall panel allows 80 and 443.

## 4. Node.js and the app

```
# Node 24 LTS (NodeSource; any Node ^22.12 || ^24 || >=26 works)
curl -fsSL https://deb.nodesource.com/setup_24.x | sudo -E bash -
sudo apt-get install -y nodejs git

# A system user for the app. Its home (/var/lib/qrypta) only holds npm's cache; the app
# itself lives in /opt/qrypta, an empty folder it owns (git clone needs an empty target).
sudo useradd --system --create-home --home-dir /var/lib/qrypta --shell /usr/sbin/nologin qrypta
sudo install -d -o qrypta -g qrypta -m 755 /opt/qrypta
sudo -u qrypta git clone https://github.com/harsha160507/Qrypta.git /opt/qrypta
cd /opt/qrypta
sudo -u qrypta npm ci
```

`/opt/qrypta` is mode 755 and git writes the files 644 (umask 022), so the `caddy` user (step 7) can read `Caddyfile` and `deploy/qrypta.caddy` in place. Check with `ls -ld /opt/qrypta` (`drwxr-xr-x qrypta qrypta`). Run every later command that writes in `/opt/qrypta` as `sudo -u qrypta`, so the files stay owned by `qrypta`.

## 5. Environment

```
sudo mkdir -p /etc/qrypta
sudo cp /opt/qrypta/.env.example /etc/qrypta/qrypta.env
sudo cp /opt/qrypta/deploy/caddy.env.example /etc/qrypta/caddy.env
sudo chown root:qrypta /etc/qrypta/qrypta.env && sudo chmod 640 /etc/qrypta/qrypta.env
sudo nano /etc/qrypta/qrypta.env     # fill in, see below
sudo nano /etc/qrypta/caddy.env      # QRYPTA_HOST=HOST
```

`/etc/qrypta/qrypta.env` (the app). Plain `KEY=value` lines, no quotes needed:

| Variable | Value on the VPS |
|---|---|
| `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Same as laptop. **Needed at build time too** (step 6 builds with this file loaded). |
| `SUPABASE_SERVICE_ROLE_KEY` | Same as laptop. Secret. |
| `ISSUER_ID`, `ISSUER_ED25519_SK`, `ISSUER_MLDSA65_SK` | Same as laptop (keeps existing slips valid). |
| `FRAUD_FINGERPRINT_KEY` | Same as laptop (keeps fingerprints comparable with earlier log rows). |
| `FRAUD_MEMBER_TOKEN` | Optional, ≥ 32 chars; empty = external `/api/fraud/events` off. |
| `FRAUD_LOG` | Empty (Supabase). `memory` only as an offline fallback. |
| `REISSUE_CLASSICAL_CUTOFF` | e.g. `2027-12-31`. Must be in the future for the upgrade demo (step 1); restart after changing. |
| `SESSION_SECRET` | Same or new (new = everyone's bank login cookie is logged out). |
| `TRUSTED_PROXY` | **`caddy`**. Empty or anything else = forwarded headers ignored and all visitors share one rate-limit bucket. |
| `OPERATOR_TOKEN` | **New**, ≥ 32 chars, no spaces: `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`. Empty = `/operator` shows 503. Put the **same value** in the laptop's `.env.local` if `npm run demo:stacking -- https://HOST` should print the alert (otherwise it only says one was raised and points at `/operator`). |

Never put a secret in a `NEXT_PUBLIC_` variable; never copy `.env.local` into git.

## 6. Build and run the app

```
cd /opt/qrypta
sudo -u qrypta bash -c 'set -a; . /etc/qrypta/qrypta.env; set +a; npm run build'
sudo cp /opt/qrypta/deploy/qrypta.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now qrypta
curl -s --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:3000/api/health   # {"ok":true,...}
journalctl -u qrypta -f                         # logs (Ctrl+C to leave)
```

The unit runs `node …/next start -H 127.0.0.1 -p 3000` directly (no npm wrapper), with telemetry off, a read-only system and only `/opt/qrypta/.next/cache` writable.

**Update** (new commits):

```
cd /opt/qrypta
sudo -u qrypta git pull && sudo -u qrypta npm ci \
  && sudo -u qrypta bash -c 'set -a; . /etc/qrypta/qrypta.env; set +a; npm run build' \
  && sudo systemctl restart qrypta
curl -s --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:3000/api/health
sudo systemctl reload caddy      # only if Caddyfile or deploy/qrypta.caddy changed
```

If `deploy/qrypta.service` or `deploy/caddy-override.conf` changed, copy them again as in steps 6 and 7 and run `sudo systemctl daemon-reload` first. Presentation sessions live in memory: a restart drops open QRs (make a new one).

## 7. Caddy (Go 1.24+)

```
# Official Caddy apt repository (https://caddyserver.com/docs/install#debian-ubuntu-raspbian)
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install caddy

caddy build-info | grep '^go'        # must say go1.24 or newer
cd /opt/qrypta && npm run check:caddy  # same check, PASS/FAIL

# The caddy user must be able to read the repo's Caddyfile and snippet (step 4):
sudo -u caddy test -r /opt/qrypta/Caddyfile && sudo -u caddy test -r /opt/qrypta/deploy/qrypta.caddy && echo readable
```

If the packaged build is older than Go 1.24, install Go ≥ 1.24 and `go install github.com/caddyserver/caddy/v2/cmd/caddy@latest`, then copy the binary over `/usr/bin/caddy`.

Point the packaged service at the repo's Caddyfile:

```
sudo mkdir -p /etc/systemd/system/caddy.service.d
sudo cp /opt/qrypta/deploy/caddy-override.conf /etc/systemd/system/caddy.service.d/override.conf
sudo systemctl daemon-reload
sudo systemctl restart caddy
journalctl -u caddy -f      # wait for "certificate obtained successfully"
```

After editing the Caddyfile, the snippet or `/etc/qrypta/caddy.env`, always use `sudo systemctl reload caddy` (or `restart`). A bare `caddy reload` from a shell does not have `QRYPTA_HOST` and fails (see Troubleshooting). To check a change first: `sudo bash -c 'set -a; . /etc/qrypta/caddy.env; set +a; caddy validate --config /opt/qrypta/Caddyfile --adapter caddyfile'`.

Optional: uncomment `email you@example.com` in the Caddyfile's global block so Let's Encrypt can warn you about the certificate.

What the Caddyfile does:
- `{$QRYPTA_HOST}` → automatic HTTPS with Let's Encrypt, http → https redirect on port 80.
- `servers { protocols h1 h2 }`: HTTP/1.1 and HTTP/2 over TCP only, no HTTP/3 (no `alt-svc` header), so the browser never switches to QUIC.
- `reverse_proxy 127.0.0.1:3000`. Caddy v2 replaces any `X-Forwarded-For` the client sent with the address it saw, because `trusted_proxies` is not set (leave it unset; only set it if another proxy is put in front of Caddy, and then `TRUSTED_PROXY=caddy` still reads the right-most entry). It also strips a client-sent `CF-Connecting-IP`.
- Headers: HSTS (1 year, no preload), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, COOP, and a `Permissions-Policy` that **allows** `camera` (QR scanning) and `publickey-credentials-get/create` (passkeys) for the site itself and switches off microphone, geolocation, payment and USB. `-Server` and `-Via` hide the server banner and the proxy hop.

## 8. Check the transport (demo step 7)

From the laptop (Node 24.5+/26 has OpenSSL 3.5):

```
npm run check:tls -- HOST
```

Expected: `key exchange X25519MLKEM768` and `PASS`. Without a new enough Node:
`openssl s_client -connect HOST:443 -servername HOST -groups X25519MLKEM768 </dev/null` (OpenSSL 3.5+) shows `Negotiated TLS1.3 group: X25519MLKEM768`.

In Chrome (124+ has it on by default): open `https://HOST`, DevTools → **Security** tab (newer Chrome calls it **Privacy and security**; open it from the `>>` overflow if hidden) → Connection: *"The connection to this site is encrypted and authenticated using TLS 1.3, X25519MLKEM768, and AES_128_GCM"*. Take a screenshot as a backup slide.

Also check: `https://HOST/api/health` → `{"ok":true}`; `http://HOST` redirects to https; `curl -sI https://HOST` shows the headers above; `curl -s http://HOST:3000` from the laptop times out (not exposed).

## 9. Phone demo checklist (every step of details.md §7.8 on HOST)

Wallet data, passkeys and the installed PWA belong to one origin. The phone wallet you used on a `trycloudflare.com` tunnel does **not** move over: set the wallet up again on `https://HOST` (PIN, passkey, install to home screen) and keep that host through the demo.

Before the demo:
- [ ] Chrome on the phone opens `https://HOST` with no warning. If Safe Browsing shows "Dangerous site" (it flagged the tunnel host, likely because of the demo bank login form), the page cannot use passkeys or install: try the fixed domain first; fallback is Safe Browsing → No protection on the demo phone, then back to Standard afterwards.
- [ ] `/wallet`: create the wallet (PIN), add the passkey, Add to Home screen, open it from the icon.
- [ ] `/operator` on the laptop: paste `OPERATOR_TOKEN` (kept for this tab only).
- [ ] Step 1 prep: empty wallet → "Demo: add last year's classical-only slips" (needs `REISSUE_CLASSICAL_CUTOFF` in the future).

Run through:
- [ ] **0 Hook**: `npm run demo:stacking -- https://HOST` from the laptop → critical "Loan stacking" alert on `/operator`. The script prints the alert only if the laptop's `.env.local` (or shell) has the **same** `OPERATOR_TOKEN` as the VPS; otherwise it says "Alert raised; open /operator to see it" and still succeeds.
- [ ] **1 Re-seal without KYC**: Upgrade → two seals, new holder keys, old slip revoked. Optional: "try it with swapped-in keys" → rejected. Then "Bank login & get slips" for the rest.
- [ ] **2 Share one fact**: laptop `/verify` (on HOST, not localhost) → SwiftDrop QR → phone scans in the wallet → green, only age + licence.
- [ ] **3 Income**: QuickCash lender QR → bands April–last month → bar view; ask for amounts → approve on the phone.
- [ ] **4 Tampering**: one changed byte and a dropped seal are both rejected.
- [ ] **5 Fraud explained**: `/operator` shows the rule and a log row (hash, verifier, time, result, location source).
- [ ] **6 Revoked replay**: revoke on `/issuer`, present again → red + "Revoked replay"; the superseded income slip fails too.
- [ ] **7 Transport**: DevTools → Security shows X25519MLKEM768.

Network: rehearse once on the venue's kind of network. Keep a **mobile hotspot** as backup for both laptop and phone (both only need to reach `https://HOST`). The laptop and phone do not need the same network.

Rate limits to keep in mind on the shared host: `demo:stacking` uses 15 of the 30 session creations and presentations per 10 min per address; behind a hotspot the laptop and phone may share one public address, so do not run it twice right before the live steps (or restart the app: `sudo systemctl restart qrypta`).

## 10. Troubleshooting

| Symptom | Check |
|---|---|
| Caddy: "unrecognized global option", or "server block without any key is global configuration" | `QRYPTA_HOST` is not set, so the site address is empty. Check `/etc/qrypta/caddy.env` has `QRYPTA_HOST=HOST`, the drop-in is installed (`systemctl cat caddy` shows `EnvironmentFile=/etc/qrypta/caddy.env`), and use `sudo systemctl reload caddy`, not a bare `caddy reload`. |
| Caddy: "permission denied" reading the Caddyfile | `/opt/qrypta` must be mode 755 and the files 644 (step 4); `sudo -u caddy test -r /opt/qrypta/Caddyfile`. |
| Caddy: "no such host" / ACME challenge failed | DNS points at the VPS? Ports 80/443 open in ufw **and** the provider's firewall? Cloudflare proxy off? |
| `check:tls` says X25519, not X25519MLKEM768 | Caddy built with Go < 1.24 (`npm run check:caddy`), or something else terminates TLS (Cloudflare orange cloud, a load balancer). |
| DevTools shows QUIC / no key exchange line | HTTP/3 is in use: the Caddyfile must keep `protocols h1 h2` and 443/udp closed; reload Chrome with a fresh tab. |
| 502 from Caddy | `systemctl status qrypta`; `curl http://127.0.0.1:3000/api/health` on the VPS. |
| Everyone hits 429 at once | `TRUSTED_PROXY` is not `caddy` (all visitors share one bucket). |
| `/operator` says "not enabled" | `OPERATOR_TOKEN` unset, shorter than 32 chars or contains a space; restart after setting it. |
| `demo:stacking` says "Alert raised; open /operator" but prints no rules | The laptop's `OPERATOR_TOKEN` differs from the VPS one (or is unset). Expected; copy the VPS value into `.env.local` to print it. |
| Bank login works but cookie lost | Must be https (Caddy sets `X-Forwarded-Proto: https`, the cookie is `Secure`). |
| Old wallet gone on the phone | Expected: a new origin is a new wallet. Set it up on HOST. |
