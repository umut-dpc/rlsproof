# rlsproof v1.0 — Calibration Set Report (Anonymized)

**Evaluated:** 2026-12-05 (`node v26.13.1`, `libpg-query@18.3.0`)  
**Scope Note:** All third-party repository identifiers and commit SHAs are anonymized (`Repo A`–`Repo L`) in public artifacts so unverified static scanner findings are never associated with external maintainers without coordinated disclosure. Named triage notes remain local only inside the gitignored `.cache/` directory.

**Measurement Caveat:** The `1/33` (`3.03%`) figure below is the **in-sample false-positive share among flagged findings on the 12-repo calibration set** after tuning 5 general precision refinements on the same cohort. It is **not** a classical negative-ground-truth false-positive rate (FPR), does **not** measure false negatives, and has **not** yet been evaluated on an independent frozen holdout cohort or on Node `20`/`22` locally.

---

## 1. Calibration Set Summary

| Metric | Target | Measured (Calibration Set) | Notes |
|---|---:|---:|---|
| External Open-Source Repos Evaluated | `>= 10` | **12** | Anonymized `Repo A`–`Repo L` |
| SQL Migration Files Scanned | — | **243** | — |
| Aggregate SQL Statements Parsed | `>= 95.0%` | **2,311 / 2,311 (100.00%)** | Measured on `node v26.13.1` |
| Total Active Findings Emitted | — | **33** | After 5 general refinements |
| Triaged True Positives (within static scope) | — | **32** | Inspected against local clones |
| Triaged False Positives / Dynamic-SQL Limit | `<= 5.0%` | **1 / 33 (3.03%)** | Share among flagged findings on calibration set |
| Unmasked Secrets in Reports/Logs | `0` | **0** | Verified across JSON/MD/SARIF |

---

## 2. Anonymized Per-Repository Calibration Breakdown

| # | Archetype | SQL Files | SQL Parsed | Scan Time | Findings (C/H/M) | Unsupported | Triage Summary |
|---|---|---:|---:|---:|---|---:|---|
| `Repo A` | Multi-provider AI chat app | 25 | 242/242 (100%) | ~230 ms | **17** (6C / 10H / 1M) | 0 | 17 triaged findings: 1 unauthenticated AI route using `service_role` lookup, 5 unguarded `SECURITY DEFINER` storage/access RPCs, 11 LLM routes lacking model allowlist and/or rate-limit/`max_tokens` caps |
| `Repo B` | Multi-tenant SaaS starter | 4 | 104/104 (100%) | ~24 ms | **0** | 0 | Clean pass (inter-procedural auth guard, capability-token lookup, and webhook signing handler verified) |
| `Repo C` | Vector/embeddings backend | 8 | 15/15 (100%) | ~109 ms | **5** (2C / 3H / 0M) | 0 | 5 triaged findings: 2 tables without RLS (+ `anon` exposure), 1 view without `security_invoker = true` joining `auth.users` |
| `Repo D` | Next.js + Stripe SaaS starter | 1 | 22/22 (100%) | ~31 ms | **0** | 0 | Clean pass |
| `Repo E` | Next.js + Supabase template | 4 | 36/36 (100%) | ~58 ms | **0** | 0 | Clean pass |
| `Repo F` | AI doc-search starter | 1 | 7/7 (100%) | ~13 ms | **0** | 0 | Clean pass |
| `Repo G` | AI chatbot starter | 1 | 8/8 (100%) | ~31 ms | **0** | 0 | Clean pass |
| `Repo H` | Large multi-migration community app | 190 | 1762/1762 (100%) | ~1083 ms | **2** (1C / 1H / 0M) | **5** | 1 triaged finding (`SELECT USING (true)` on audit table) + 1 static-scope FP (a `SECURITY DEFINER` function dynamically revoked inside a `DO $$` loop, explicitly reported under `UNSUPPORTED / SKIPPED`) |
| `Repo I` | Auth/account starter kit | 1 | 15/15 (100%) | ~89 ms | **1** (0C / 1H / 0M) | 0 | 1 triaged finding (`SECURITY DEFINER` function reading `auth.users` without `SET search_path`) |
| `Repo J` | Workspace SaaS starter | 3 | 75/75 (100%) | ~64 ms | **4** (3C / 1H / 0M) | 0 | 4 triaged findings (unscoped `INSERT` policy on `storage.objects`; permissive `true` policies on tenant/join tables) |
| `Repo K` | Full-stack web starter | 3 | 23/23 (100%) | ~51 ms | **2** (2C / 0H / 0M) | 0 | 2 triaged findings (2 unguarded `SECURITY DEFINER` storage helper functions) |
| `Repo L` | Drizzle + Edge starter | 2 | 2/2 (100%) | ~7 ms | **2** (2C / 0H / 0M) | 0 | 2 triaged findings (2 tables including credentials fields created in `public` schema without RLS) |

---

## 3. General Precision Refinements Applied During Calibration

During the first calibration pass (`57` raw findings), manual triage surfaced 5 general false-positive patterns fixed in `src/` with regression tests added to `test/fixtures.test.js`:

1. **Inter-procedural SQL auth guards (`src/sql/state-graph.js`):** Functions delegating authorization to another tracked SQL function now inherit `hasAuthGuard` iteratively across the SQL call graph.
2. **Capability-token RPC lookups (`src/sql/sql-rules.js`):** `SECURITY DEFINER` functions with `SET search_path`, revoked `PUBLIC`/`anon` `EXECUTE`, and an explicit secret-token filter (`WHERE token = ...`) are recognized rather than misflagged.
3. **Public-read storage policies when `public` column is omitted (`src/sql/state-graph.js`, `src/sql/sql-rules.js`):** Distinguishes omitted `public` column (`null`) from explicit `public = false` on `storage.buckets` so read-only `SELECT` policies on public-asset buckets avoid false alarms while unguarded `INSERT` policies still trigger `CRITICAL`.
4. **Non-inference SDK methods & custom auth helpers (`src/surface/ai-api-scanner.js`):** Targets paid inference/embedding endpoints rather than management calls (e.g. `openai.beta.assistants.list()`), strips JS/TS comments before rule checks, recognizes common server profile/auth helpers and webhook handler wrappers, and checks nested request settings (`chatSettings.model`).
5. **Supabase CLI local dev demo JWT in migrations (`src/surface/secret-scanner.js`):** Ignores the well-known public Supabase CLI demo `service_role` token inside `supabase/migrations/*.sql` (while still flagging any non-demo token everywhere and flagging even the demo `service_role` JWT in client/frontend code).

---

## 4. `UNSUPPORTED / SKIPPED` Transparency

In `Repo H`, 5 `DO $$` blocks containing dynamic `CREATE POLICY` or `EXECUTE format('REVOKE EXECUTE ...')` statements were surfaced explicitly in `unsupported[]` (`DYNAMIC_DO_BLOCK`), shifting scan status to `FAIL_WITH_UNSUPPORTED` rather than silently ignoring dynamic SQL.

---

## 5. Synthetic Demo Sanity Check (Separate from External Cohort)

- **`supabase-proof-demo`** (local synthetic demo repository): `43/43` SQL statements parsed (**100%**), `3` `CRITICAL` findings detected on the intentionally vulnerable demo client (`VITE_SUPABASE_SERVICE_ROLE_KEY`, hardcoded `service_role` JWT, and report echo), with all secret values redacted in output.
