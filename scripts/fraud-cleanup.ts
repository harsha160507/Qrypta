// Fraud log retention (§7.5): delete verification events and alerts older than 30 days.
// The app also sweeps at most once an hour while it records events; this is the manual (or
// cron) version. Uses the service-role key from the environment.
//
// Usage: npm run fraud:cleanup            (reads .env.local)
//        npm run fraud:cleanup -- --days 7
import { createClient } from "@supabase/supabase-js";
import { RETENTION_MS } from "@/lib/fraud/log";
import { deleteFraudRowsOlderThan } from "@/lib/fraud/retention";

const i = process.argv.indexOf("--days");
const days = i > 0 ? Number(process.argv[i + 1]) : RETENTION_MS / 86_400_000;
if (!Number.isFinite(days) || days < 1) {
  console.error("--days must be a number >= 1");
  process.exit(1);
}
const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!url || !key) {
  console.error("NEXT_PUBLIC_SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set (run via npm run fraud:cleanup to load .env.local)");
  process.exit(1);
}
const cutoff = Date.now() - days * 86_400_000;
deleteFraudRowsOlderThan(createClient(url, key, { auth: { persistSession: false } }), cutoff)
  .then((n) => console.log(`Deleted ${n.events} events and ${n.alerts} alerts older than ${new Date(cutoff).toISOString()}.`))
  .catch((e) => {
    console.error(e instanceof Error ? e.message : e);
    process.exitCode = 1;
  });
