import "server-only";
// Service-role Supabase client. Bypasses row level security, so it must never
// reach the browser: the server-only import makes that a build error.
import { createClient } from "@supabase/supabase-js";

export const supabaseAdmin = () =>
  createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!, {
    auth: { persistSession: false },
  });
