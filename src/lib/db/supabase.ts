// Supabase client for browser and server code, using the public key only.
// Never stores raw Aadhaar or documents: only ids, hashes, status.
// The service-role client lives in ./supabase-admin.ts (server only).
import { createClient } from "@supabase/supabase-js";

export const supabaseBrowser = () =>
  createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
