# Deploy (phase 8)

The demo runs `next build && next start` on an **Azure Linux VM** (Ubuntu 24.04), behind Caddy, on the
VM's free Azure hostname `<label>.<region>.cloudapp.azure.com` (an own domain is optional).
Caddy gets a Let's Encrypt certificate and, when built with Go 1.24 or later, negotiates the
hybrid post-quantum key exchange **X25519MLKEM768** with Chrome (demo step 7).

```
phone / laptop ──https (X25519MLKEM768)──> Caddy :443 on the Azure VM ──http──> next start 127.0.0.1:3000 ──> Supabase
```

Why a plain VM and not App Service, Container Apps, Static Web Apps or Front Door: those terminate TLS on
Azure's own front end, so DevTools would show Azure's key exchange instead of Caddy's X25519MLKEM768, and
they may run several instances, while presentation sessions live in one process's memory. A VM keeps the
exact setup tested locally: Caddy is the TLS endpoint and there is one Next process.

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

- An Azure subscription with credit (e.g. the $100 student credit). Everything below fits in one resource group, so it can be deleted in one command afterwards.
- The Azure CLI: easiest is **Azure Cloud Shell** (the `>_` icon in the portal, Bash), which is already logged in. Or install `az` on the laptop and run `az login`.
- An SSH key: Cloud Shell or `az vm create --generate-ssh-keys` makes one (`~/.ssh/id_rsa`) if you have none.
- The live Supabase project with migrations 001, 002 and 003 already applied (they are). Nothing to migrate for phase 8. Supabase is reached over the internet from the VM; nothing to configure on the Azure side.
- Your `.env.local` values from the laptop (Supabase, issuer keys, `FRAUD_FINGERPRINT_KEY`, `SESSION_SECRET`, ...). Keep the **same issuer keys**: slips already issued stay verifiable.

Below, `HOST` is the VM's full hostname, e.g. `qrypta-demo.centralindia.cloudapp.azure.com`.

## 2. Create the VM (Azure CLI)

Pick a DNS label that is unique in the region (lowercase letters, digits, hyphens), e.g. `qrypta-demo`, and a region your subscription allows (`centralindia` is closest to Pune; student subscriptions sometimes allow only some regions: if creation fails with a policy or quota error, try `southindia`, `eastus` or another).

```
RG=qrypta-rg
VM=qrypta-vm
LOC=centralindia
LABEL=qrypta-demo

az group create -n $RG -l $LOC

az vm create -g $RG -n $VM -l $LOC \
  --image Ubuntu2404 --size Standard_B2s \
  --admin-username azureuser --generate-ssh-keys \
  --public-ip-sku Standard --public-ip-address-dns-name $LABEL \
  --os-disk-size-gb 30 --storage-sku StandardSSD_LRS

az vm show -d -g $RG -n $VM --query fqdns -o tsv      # → HOST
az vm show -d -g $RG -n $VM --query publicIps -o tsv  # the VM's public IPv4
```

- **Size:** `Standard_B2s` (2 vCPU, 4 GB) builds Next comfortably. `Standard_B1ms` (1 vCPU, 2 GB) costs about half and works if you add swap (section 4); `B1s` (1 GB) is too small for `next build`. If a size is not offered in the region, `az vm list-skus -l $LOC --size Standard_B --output table` lists what is.
- **Static address and name:** a Standard public IP is static, so `HOST` and the IP stay the same when the VM is stopped and started. The certificate Caddy gets stays valid across restarts.
- **IPv6:** the VM gets IPv4 only. That is fine; do not add IPv6.

SSH in (from Cloud Shell or the laptop that holds the key):

```
ssh azureuser@HOST
```

Using your own domain instead (optional): add a `CNAME` record `qrypta.example.com → HOST` (or an `A` record to the public IP) and use the domain as `HOST` everywhere below. If the domain is on Cloudflare, set the record to **DNS only** (grey cloud): a proxied record would terminate TLS at Cloudflare, and DevTools would show Cloudflare's key exchange, not Caddy's.

## 3. Firewall: Azure network security group, plus ufw

`az vm create` made a network security group (`${VM}NSG`) that allows only SSH (22) in. Open 80 and 443 over **TCP only**:

```
az network nsg rule create -g $RG --nsg-name ${VM}NSG -n allow-http-https \
  --priority 1010 --direction Inbound --access Allow --protocol Tcp \
  --destination-port-ranges 80 443 --source-address-prefixes Internet
```

(`az vm open-port --port 80,443` also works but opens UDP too; the rule above keeps 443/udp closed.)

Recommended: allow SSH only from your own address (re-run with the new address if it changes, or use Cloud Shell's address):

```
az network nsg rule update -g $RG --nsg-name ${VM}NSG -n default-allow-ssh \
  --source-address-prefixes $(curl -s https://api.ipify.org)/32
```

Inside the VM, ufw as a second layer (allow SSH **before** enabling, or you lock yourself out):

```
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp      # Let's Encrypt HTTP challenge + redirect to https
sudo ufw allow 443/tcp     # https
sudo ufw enable
```

Keep 443/udp closed: the Caddyfile serves HTTP/1.1 and HTTP/2 over TCP only (`servers { protocols h1 h2 }`, no HTTP/3), so Chrome always makes the TCP TLS 1.3 handshake that demo step 7 shows. Port 3000 stays closed. The app also binds to 127.0.0.1 only (`npm run start:prod`), so it is unreachable from outside even without a firewall. This matters: the app trusts the client address in `X-Forwarded-For` (rate limits), which is only safe when Caddy is the only way in.

### Credit: costs, stopping and deleting

- Set a budget alert first: portal → **Cost Management → Budgets → Add**, e.g. $20 with email alerts at 50 % and 90 %.
- The VM bills per hour while running. Between rehearsals, **deallocate** it (compute stops billing; the static IP and disk keep billing a little):
  `az vm deallocate -g $RG -n $VM` and later `az vm start -g $RG -n $VM`. Both services are enabled in systemd, so the site comes back on its own a minute after start (check `https://HOST/api/health`). Note `az vm stop` alone does **not** stop billing; use `deallocate`.
- Do not set Azure auto-shutdown on the demo day (or set it well after the slot).
- Check the current hourly price for your size and region in the Azure pricing calculator; a B2s left running for a month uses roughly a third of a $100 credit, a B1ms about half that.
- When the hackathon is over, delete everything: `az group delete -n $RG --yes`.

## 4. Node.js and the app

Only on a 2 GB VM (`Standard_B1ms`): add 2 GB of swap first so `next build` does not run out of memory.

```
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

```
sudo apt-get update && sudo apt-get upgrade -y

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

| Variable | Value on the VM |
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
- [ ] **0 Hook**: `npm run demo:stacking -- https://HOST` from the laptop → critical "Loan stacking" alert on `/operator`. The script prints the alert only if the laptop's `.env.local` (or shell) has the **same** `OPERATOR_TOKEN` as the VM; otherwise it says "Alert raised; open /operator to see it" and still succeeds.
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
| Caddy: "no such host" / ACME challenge failed | `QRYPTA_HOST` equals the VM's `fqdns` exactly (`az vm show -d ... --query fqdns`)? Ports 80/443 open in ufw **and** the Azure NSG (`az network nsg rule list -g $RG --nsg-name ${VM}NSG -o table`)? Own domain: DNS points at the VM, Cloudflare proxy off? |
| `check:tls` says X25519, not X25519MLKEM768 | Caddy built with Go < 1.24 (`npm run check:caddy`), or something else terminates TLS (Cloudflare orange cloud, an Azure Application Gateway / Front Door / load balancer with TLS). |
| Site down after a break | The VM was deallocated or auto-shut down: `az vm start -g $RG -n $VM`, wait a minute, check `/api/health`. |
| `az vm create` fails with a policy, region or quota error | Student subscriptions limit regions and sizes: try another region or `Standard_B1ms`. |
| SSH times out | The NSG SSH rule is limited to an old address of yours: update it (section 3), or use portal → VM → **Run command** / **Serial console**. |
| `next build` killed / "JavaScript heap out of memory" | Too little RAM: add swap (section 4) or resize to `Standard_B2s` (`az vm resize -g $RG -n $VM --size Standard_B2s`). |
| DevTools shows QUIC / no key exchange line | HTTP/3 is in use: the Caddyfile must keep `protocols h1 h2` and 443/udp closed; reload Chrome with a fresh tab. |
| 502 from Caddy | `systemctl status qrypta`; `curl http://127.0.0.1:3000/api/health` on the VM. |
| Everyone hits 429 at once | `TRUSTED_PROXY` is not `caddy` (all visitors share one bucket). |
| `/operator` says "not enabled" | `OPERATOR_TOKEN` unset, shorter than 32 chars or contains a space; restart after setting it. |
| `demo:stacking` says "Alert raised; open /operator" but prints no rules | The laptop's `OPERATOR_TOKEN` differs from the VM one (or is unset). Expected; copy the VM value into `.env.local` to print it. |
| Bank login works but cookie lost | Must be https (Caddy sets `X-Forwarded-Proto: https`, the cookie is `Secure`). |
| Old wallet gone on the phone | Expected: a new origin is a new wallet. Set it up on HOST. |
