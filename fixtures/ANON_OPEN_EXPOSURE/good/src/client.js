import { createClient } from "@supabase/supabase-js";

// Anon key on frontend is valid when RLS isolates mutations to authenticated owners
export const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY
);
