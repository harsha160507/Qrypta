// Reset to the demo starting state (details.md §7.8, phase 9): no slips, no reissue nonces,
// an empty fraud log, status list "1" all clear with next_index 0. Then prints the steps the
// script cannot do itself: restart the server (sessions and rate limits live in its memory)
// and delete the wallet on the phone (/wallet?reset=demo, shown as a QR to scan).
//
// Usage: npm run demo:reset                         dry run: shows what would be deleted
//        npm run demo:reset -- --yes                deletes
//        npm run demo:reset -- https://x.trycloudflare.com [--yes]   wallet link for that host
import { createClient } from "@supabase/supabase-js";
import QRCode from "qrcode";
import { describeTables, resetDemo } from "@/lib/demo/reset";
import { supabaseDemoStore } from "@/lib/demo/reset-store";

const args = process.argv.slice(2);
const apply = args.includes("--yes");
const unknown = args.filter((a) => a.startsWith("-") && a !== "--yes");
if (unknown.length) {
  console.error(`Unknown option ${unknown.join(" ")}. Usage: npm run demo:reset -- [base url] [--yes]`);
  process.exit(1);
}
const baseArg = args.find((a) => !a.startsWith("-")) ?? "http://localhost:3000";
let base: URL;
try {
  base = new URL(baseArg);
  if (base.protocol !== "https:" && base.protocol !== "http:") throw new Error();
} catch {
  console.error(`Not an http(s) URL: ${baseArg}`);
  process.exit(1);
}

const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!url || !key) {
  console.error("NEXT_PUBLIC_SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set (run via npm run demo:reset to load .env.local)");
  process.exit(1);
}

async function main() {
  const store = supabaseDemoStore(createClient(url!, key!, { auth: { persistSession: false } }));
  console.log(`Supabase: ${new URL(url!).host}`);
  const report = await resetDemo(store, { apply });

  console.log(apply ? "\nBefore:" : "\nDry run (nothing changed). Would delete or reset:");
  for (const line of describeTables(report.before)) console.log(`  ${line}`);
  if (report.applied && report.after && report.deleted) {
    const d = report.deleted;
    console.log(
      `\nDeleted ${d.slips} slips (${d.supersededLinks} superseded_by links cleared first), ${d.reissueNonces} reissue nonces, ` +
        `${d.verificationEvents} fraud log events, ${d.fraudAlerts} fraud alerts.`,
    );
    console.log("After:");
    for (const line of describeTables(report.after)) console.log(`  ${line}`);
  } else {
    console.log("\nRun `npm run demo:reset -- --yes` to do it.");
  }

  const walletReset = new URL("/wallet?reset=demo", base).toString();
  console.log(`
Next steps${apply ? "" : " (after the real reset)"}:
  1. Restart the server (Ctrl+C, then \`npm start\`; on Windows stop it by PID tree:
     taskkill /PID <pid> /T /F). Open QRs, sessions and rate limits live in its memory.
  2. Wallet: the script cannot touch the phone's IndexedDB. Open this on the phone
     (in the installed wallet app, or the same browser) and tap "Delete wallet":
       ${walletReset}`);
  if (base.hostname === "localhost" || base.hostname === "127.0.0.1") {
    console.log("     (localhost is this laptop only: pass the tunnel URL, e.g. npm run demo:reset -- https://<words>.trycloudflare.com)");
  }
  try {
    console.log(await QRCode.toString(walletReset, { type: "terminal", small: true, errorCorrectionLevel: "L" }));
  } catch {
    /* the link above is enough */
  }
  console.log("  3. Set up the wallet again (PIN, optional fingerprint), then follow docs/demo.md.");
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exitCode = 1;
});
