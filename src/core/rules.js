/**
 * Canonical rule registry for rlsproof v1.0.
 * Twelve high-signal defensive rules covering PostgreSQL/Supabase cumulative
 * migration state, hardcoded/client-exposed secrets, Edge Function JWT gates,
 * and OWASP API4 AI endpoint cost protection.
 */

export const RULES = {
  RLS_DISABLED: {
    id: "RLS_DISABLED",
    severity: "CRITICAL",
    category: "SQL / Row Level Security",
    title: "Row Level Security is disabled on an exposed table",
    description:
      "Tables in PostgREST-exposed schemas without ENABLE ROW LEVEL SECURITY are readable and writable via the Data API according to base role grants.",
    remediation:
      "Enable RLS with `ALTER TABLE <schema>.<table> ENABLE ROW LEVEL SECURITY;` and define explicit per-command policies.",
    cwe: "CWE-284",
    owasp: "API1:2023 Broken Object Level Authorization",
  },
  RLS_PERMISSIVE_TAUTOLOGY: {
    id: "RLS_PERMISSIVE_TAUTOLOGY",
    severity: "CRITICAL",
    category: "SQL / Row Level Security",
    title: "Permissive RLS policy uses an always-true tautology without restrictive narrowing",
    description:
      "A permissive policy evaluates to TRUE (for example `USING (true)`, `1 = 1`, or `WITH CHECK (true)`) for client roles with no covering AS RESTRICTIVE policy.",
    remediation:
      "Replace the tautology with an explicit tenant or ownership predicate such as `user_id = auth.uid()` or `public.is_org_member(org_id)`.",
    cwe: "CWE-863",
    owasp: "API1:2023 Broken Object Level Authorization",
  },
  RLS_INSERT_MISSING_WITH_CHECK: {
    id: "RLS_INSERT_MISSING_WITH_CHECK",
    severity: "HIGH",
    category: "SQL / Row Level Security",
    title: "INSERT policy omits WITH CHECK constraint",
    description:
      "An INSERT policy without a WITH CHECK expression allows client roles to insert arbitrary rows, including rows owned by other users or tenants.",
    remediation:
      "Add an explicit `WITH CHECK (...)` predicate verifying ownership or tenant membership on inserted rows.",
    cwe: "CWE-284",
    owasp: "API1:2023 Broken Object Level Authorization",
  },
  RLS_USER_METADATA_TRUST: {
    id: "RLS_USER_METADATA_TRUST",
    severity: "HIGH",
    category: "SQL / Row Level Security",
    title: "RLS policy trusts client-modifiable user_metadata",
    description:
      "Auth `user_metadata` (`raw_user_meta_data`) can be updated by authenticated end-users via `supabase.auth.updateUser()` and must not be used for authorization.",
    remediation:
      "Use server-controlled `app_metadata` or database membership/role tables instead of `user_metadata` inside RLS policies.",
    cwe: "CWE-639",
    owasp: "API5:2023 Broken Function Level Authorization",
  },
  SECURITY_DEFINER_UNSAFE_RPC: {
    id: "SECURITY_DEFINER_UNSAFE_RPC",
    severity: "CRITICAL",
    category: "SQL / RPC Security",
    title: "Callable SECURITY DEFINER function lacks search_path pinning or caller authorization",
    description:
      "An exposed SECURITY DEFINER function executable by PUBLIC, anon, or authenticated runs with owner privileges (bypassing RLS) without pinning `search_path` and/or checking caller authorization.",
    remediation:
      "Prefer `SECURITY INVOKER`; when `SECURITY DEFINER` is required, add `SET search_path = ''`, enforce `auth.uid()` / membership checks inside the body, and revoke unnecessary `EXECUTE` grants.",
    cwe: "CWE-269",
    owasp: "API5:2023 Broken Function Level Authorization",
  },
  VIEW_MISSING_SECURITY_INVOKER: {
    id: "VIEW_MISSING_SECURITY_INVOKER",
    severity: "HIGH",
    category: "SQL / Views",
    title: "Exposed view runs with definer privileges (missing security_invoker = true)",
    description:
      "PostgreSQL views execute with the view creator's privileges by default, bypassing underlying table RLS policies for API callers.",
    remediation:
      "Create or alter the view with `WITH (security_invoker = true)` (PostgreSQL 15+) or revoke client `SELECT` grants.",
    cwe: "CWE-284",
    owasp: "API1:2023 Broken Object Level Authorization",
  },
  STORAGE_BUCKET_OVEREXPOSED: {
    id: "STORAGE_BUCKET_OVEREXPOSED",
    severity: "CRITICAL",
    category: "SQL / Storage",
    title: "Supabase Storage bucket or objects policy allows cross-tenant or sensitive public access",
    description:
      "Storage policies that only check `bucket_id` without owner/folder scoping, or sensitive buckets marked `public = true`, expose cross-tenant object uploads or reads.",
    remediation:
      "Set sensitive buckets to `public = false` and enforce path/owner checks such as `(storage.foldername(name))[1] = auth.uid()::text` or tenant membership.",
    cwe: "CWE-284",
    owasp: "API1:2023 Broken Object Level Authorization",
  },
  SECRET_HARDCODED_OR_CLIENT_EXPOSED: {
    id: "SECRET_HARDCODED_OR_CLIENT_EXPOSED",
    severity: "CRITICAL",
    category: "Surface / Secrets",
    title: "Privileged secret key, token, or client-exposed privileged environment variable detected",
    description:
      "Hardcoded service_role JWTs, LLM/payment secret keys, credentialed Postgres URIs, or client-bundled `VITE_`/`NEXT_PUBLIC_` secret variables bypass all access boundaries.",
    remediation:
      "Move secrets to server-only environment variables or Edge Function secrets, remove `VITE_`/`NEXT_PUBLIC_` prefixes from privileged keys, and rotate exposed credentials.",
    cwe: "CWE-798",
    owasp: "API2:2023 Broken Authentication",
  },
  ANON_OPEN_EXPOSURE: {
    id: "ANON_OPEN_EXPOSURE",
    severity: "HIGH",
    category: "SQL + Surface / Anon Exposure",
    title: "Unauthenticated anon role has open write or privileged execution access",
    description:
      "While Supabase `anon` keys are intentionally public client identifiers, combining active `anon` access with permissive `TO anon` writes, RLS-disabled grants, or unsafe `SECURITY DEFINER` grants exposes data without login.",
    remediation:
      "Restrict write policies and sensitive RPC execution to `authenticated` (or server-side `service_role`) with explicit ownership checks.",
    cwe: "CWE-306",
    owasp: "API2:2023 Broken Authentication",
  },
  EDGE_FUNCTION_VERIFY_JWT_DISABLED: {
    id: "EDGE_FUNCTION_VERIFY_JWT_DISABLED",
    severity: "HIGH",
    category: "Surface / Edge Functions",
    title: "Edge Function disables verify_jwt without alternative authentication or webhook signature check",
    description:
      "Setting `verify_jwt = false` in `supabase/config.toml` without verifying a webhook HMAC signature or checking bearer/user auth exposes the Edge Function to unauthenticated callers.",
    remediation:
      "Enable `verify_jwt = true` in `supabase/config.toml` or enforce cryptographic webhook signature / manual `supabase.auth.getUser()` validation inside the handler.",
    cwe: "CWE-306",
    owasp: "API2:2023 Broken Authentication",
  },
  AI_ENDPOINT_NO_AUTH: {
    id: "AI_ENDPOINT_NO_AUTH",
    severity: "CRITICAL",
    category: "Surface / OWASP API4 AI Protection",
    title: "Paid AI/LLM API endpoint lacks caller authentication",
    description:
      "An API route or Edge Function invokes a server-billed LLM provider without verifying caller identity or session authentication, allowing anonymous cost-drain attacks.",
    remediation:
      "Require verified authentication (e.g. `verify_jwt = true` + `auth.getUser()` or server session verification) before invoking any paid AI provider.",
    cwe: "CWE-306",
    owasp: "API4:2023 Unrestricted Resource Consumption",
  },
  AI_ENDPOINT_UNBOUNDED_COST: {
    id: "AI_ENDPOINT_UNBOUNDED_COST",
    severity: "HIGH",
    category: "Surface / OWASP API4 AI Protection",
    title: "Authenticated AI endpoint lacks rate limit/budget cap, max_tokens limit, or model allowlist",
    description:
      "Even with a valid free-tier `authenticated` JWT, AI endpoints without per-user budget/rate limits, server-enforced `max_tokens`, and a model allowlist can be drained by automated bots (OWASP API4).",
    remediation:
      "Enforce a server-side model allowlist, clamp `max_tokens` / input size, and apply atomic rate-limit or credit budget checks prior to upstream LLM requests.",
    cwe: "CWE-770",
    owasp: "API4:2023 Unrestricted Resource Consumption",
  },
};

export const RULE_LIST = Object.values(RULES);
