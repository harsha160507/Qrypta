# Setup (phase 0)

This gets Qrypta running on your laptop and opening on your phone over `https://`.
You need Node.js 22.12 or newer (24 LTS recommended) and npm. Check with `node -v`; older versions make `npm test` fail. Run every command from the project folder.

## 1. Install the packages

```
npm install
```

npm may warn that `esbuild` has an install script "not yet covered by allowScripts". You can ignore it; everything still works.

Check that it works:

```
npm test
```

## 2. Create the Supabase database (free)

Supabase is the hosted database. You only do this once.

1. Go to <https://supabase.com>, sign up, and click **New project**. Pick any name and a database password (save it somewhere), and the region closest to you. Wait a minute while it starts.
2. In the left menu open **SQL Editor**, click **New query**, paste the whole contents of [supabase/migrations/001_init.sql](../supabase/migrations/001_init.sql) and click **Run**. You should see "Success". The tables now appear under **Table Editor**, each with row level security (RLS) turned on. That is on purpose: with RLS on and no rules, the public key in the browser cannot read or change anything; only the app's server code can.
3. Make your own settings file by copying the example:
   ```
   cp .env.example .env.local
   ```

   (In PowerShell: `Copy-Item .env.example .env.local`.)
4. In Supabase open **Project Settings** (gear icon), then **API** (it may be called **Data API** / **API Keys**). Copy these into `.env.local`:

   | Supabase shows | Put it in `.env.local` as |
   |---|---|
   | Project URL | `NEXT_PUBLIC_SUPABASE_URL` |
   | Publishable key (`sb_publishable_…`), or the legacy `anon` key | `NEXT_PUBLIC_SUPABASE_ANON_KEY` |
   | Secret key (`sb_secret_…`), or the legacy `service_role` key | `SUPABASE_SERVICE_ROLE_KEY` |

   New projects show the `sb_publishable_` / `sb_secret_` keys first; the older `anon` / `service_role` keys are under a **Legacy API keys** tab. Either pair works.

The secret (service-role) key can read and write everything, so never share it, never put it in a variable starting with `NEXT_PUBLIC_` (those are sent to the browser), and never commit `.env.local` (git already ignores every `.env*` file except `.env.example`).

Leave the issuer key lines (`ISSUER_ED25519_SK`, `ISSUER_MLDSA65_SK`) and `FRAUD_FINGERPRINT_KEY` empty for now. Issuer keys are generated in phase 1 with `npm run keys:issuer`.

Also set `SESSION_SECRET` (phase 3): the key that signs the mock bank login cookie. Generate one with:

```
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

and paste the output after `SESSION_SECRET=` in `.env.local`. Without it, bank login and `/api/issue` return an error.

Two more lines in `.env.local` (phase 8):

- `OPERATOR_TOKEN=`: run the same command again (a **different** value, at least 32 characters, no spaces) and paste it here. The fraud-operator page `/operator` asks for this token and answers 503 ("not enabled") without it, in dev too; `npm run demo:stacking` reads it from `.env.local` to print the alert. Restart `npm run dev` after setting it.
- `TRUSTED_PROXY=cloudflare` while you test through the tunnel (section 4), so rate limits count each visitor's real address. Leave it empty on plain `localhost` without the tunnel.

The app still starts if these values are empty; only the parts that talk to the database will fail.

## 3. Install cloudflared (for HTTPS on the phone)

Passkeys, the camera (QR scanning) and the offline wallet only work on `https://` pages. A plain `http://192.168.x.x` address does not count. A free Cloudflare "quick tunnel" gives your laptop a temporary `https://` address, with no account needed.

On Windows, in PowerShell or Command Prompt:

```
winget install --id Cloudflare.cloudflared
```

Close and reopen the terminal afterwards, then check it works:

```
cloudflared --version
```

## 4. Run the app and open it on your phone

You need **two terminals**, both in the project folder.

Terminal 1, start the app:

```
npm run dev
```

Open <http://localhost:3000> on the laptop to check it loads. <http://localhost:3000/api/health> should show `{"ok":true,"phase":0}`.

Terminal 2, start the tunnel:

```
npm run tunnel
```

After a few seconds it prints a box with an address like `https://some-random-words.trycloudflare.com`. Open that address on your phone (any network, it does not need to be the same Wi-Fi). The Qrypta home page should load with a padlock and no certificate warning.

Notes:

- **The address changes every time** you start `npm run tunnel`. Use the new one each time. Passkeys created on an old address will not work on a new one, which is fine while developing.
- Keep both terminals open while you test. Stop them with `Ctrl+C`.
- The dev server already accepts requests from `*.trycloudflare.com` (see `allowedDevOrigins` in `next.config.ts`).
- Test passkeys and the camera through the tunnel address. `localhost` works on the laptop but not on the phone.
- **Set `TRUSTED_PROXY=cloudflare` in `.env.local` while tunnelling** (and restart `npm run dev`), so rate limits count each visitor's real address (`CF-Connecting-IP`). Empty = no forwarded header is trusted and every visitor shares one rate-limit bucket, so the phone and laptop use up each other's limits.
- **Set `OPERATOR_TOKEN`** (at least 32 characters, no spaces: `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`) to use `/operator`; the page asks for it once per tab. Without it the dashboard answers 503.
- The tunnel is for development only. The final demo runs behind Caddy on your own domain: see [deploy.md](deploy.md) (phase 8).

## Phase 0 is done when

The home page loads on your phone over `https://` with no certificate warning.
