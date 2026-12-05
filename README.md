# rlsproof

**Defensive, local-only static security scanner for Supabase PostgreSQL migrations, hardcoded/client-exposed secrets, Edge Function JWT gates, and OWASP API4 AI endpoint cost protection.**

`rlsproof` never connects to live databases, never scans remote URLs, and never ships code off your machine. It replays your ordered `supabase/migrations/*.sql` history through the real PostgreSQL parser (`libpg-query@18.3.0` WASM) into a cumulative schema state graph, then combines that final database state with repository secret, `supabase/config.toml`, and LLM API route checks.

---

## Key Capabilities

1. **Cumulative Multi-Migration SQL State Graph (M1):**
   - Evaluates the **final state** after replaying `CREATE/ALTER/DROP POLICY`, `AS RESTRICTIVE` narrowing, `ENABLE/DISABLE/FORCE RLS`, `GRANT/REVOKE`, `ALTER DEFAULT PRIVILEGES`, `VIEW` `security_invoker`, `SECURITY DEFINER` RPCs + inter-procedural auth-guard propagation, and `storage.buckets` / `storage.objects`.
   - **Honest `UNSUPPORTED / SKIPPED` Reporting:** Dynamic `DO $$` DDL blocks, `CREATE RULE`, `psql` meta-commands, or unparseable statements are explicitly listed under `UNSUPPORTED / SKIPPED` (`status: INCOMPLETE`, `WARN_WITH_UNSUPPORTED`, or `FAIL_WITH_UNSUPPORTED`) — `rlsproof` never silently marks unknown SQL as safe.
2. **Low-False-Positive Rules Calibrated Against Real Schemas:**
   - **PostgreSQL `WITH CHECK` inheritance:** `UPDATE` and `ALL` policies omitting `WITH CHECK` inherit `USING` in PostgreSQL; only `INSERT` policies missing `WITH CHECK` are flagged.
   - **Supabase `anon` key accuracy:** Public `anon` / `publishable` client keys are **not** flagged as secrets; findings trigger only when open `anon` writes, RLS-disabled tables, or unguarded `anon`-executable `SECURITY DEFINER` RPCs exist.
   - **Scoped `SECURITY DEFINER` checks:** Trigger functions (`RETURNS trigger`), revoked functions (`REVOKE EXECUTE ... FROM PUBLIC`), and functions with both `SET search_path` and caller/membership authorization checks pass cleanly.
3. **OWASP API4 AI Wallet-Drain & Edge Function Surface Checks (M2-Lite):**
   - Detects `verify_jwt = false` in `supabase/config.toml` when handlers lack webhook HMAC signatures or manual auth.
   - Detects unauthenticated AI/LLM routes (`AI_ENDPOINT_NO_AUTH`) and authenticated LLM routes missing model allowlists, `max_tokens` caps, or per-user rate-limit/budget checks (`AI_ENDPOINT_UNBOUNDED_COST`).
   - Strips JS/TS comments before rule matching so `// TODO: add requireAuth` comments never suppress findings.
   - Masks all detected secret literals (`sb_secret_*`, `sk-proj-*`, `sk-ant-*`, `AIza*`, `sk_live_*`, `rk_live_*`, `whsec_*`, privileged JWTs, Postgres URIs) across all findings, `UNSUPPORTED` SQL snippets, and parser error messages.

---

## Quickstart

```bash
# Scan current repository (Markdown report to stdout)
npx rlsproof scan .
# Or pass a path directly:
npx rlsproof .

# Output SARIF 2.1.0 and fail CI on HIGH or CRITICAL findings
npx rlsproof scan . --format sarif --out rlsproof-report.sarif --fail-on high

# Single-pass report + compact JSON summary
npx rlsproof scan . --format sarif --out rlsproof-report.sarif --summary-out summary.json --quiet

# JSON output + fail on unsupported dynamic SQL statements too
npx rlsproof scan . --format json --strict-unsupported

# Create and enforce a baseline for existing findings
npx rlsproof scan . --write-baseline .rlsproof-baseline.json --fail-on none --quiet
npx rlsproof scan . --baseline .rlsproof-baseline.json
```

Local development inside this repository:

```bash
npm test
npm run gate0
npm run eval:repos
```

---

## CLI Options

| Flag | Default | Description |
|---|---|---|
| `--format <md\|json\|sarif>` | `md` | Report format |
| `--out <file>` | stdout | Write report to file |
| `--summary-out <file>` | — | Write compact JSON summary (`status`, `exitCode`, counts, `parseRate`) |
| `--fail-on <critical\|high\|medium\|low\|none>` | `high` | Exit `1` when active findings meet or exceed severity (lower-severity hits report `status: WARN`) |
| `--strict-unsupported` | `false` | Also exit `1` if any `UNSUPPORTED` SQL statement is skipped |
| `--baseline <file>` | — | Suppress findings whose deterministic fingerprints match baseline |
| `--write-baseline <file>` | — | Save current finding fingerprints to baseline JSON |
| `--ignore-file <file>` | `.rlsproofignore` | Custom ignore file path |
| `--no-ignore` | `false` | Ignore `.rlsproofignore` |
| `--quiet` | `false` | Suppress stdout when `--out` is specified |

Exit codes: `0` pass (or findings below `--fail-on` threshold) · `1` blocking findings >= `--fail-on` (or unsupported with `--strict-unsupported`) · `2` CLI/runtime error.

---

## Rules (`rlsproof rules`)

1. `RLS_DISABLED` (`CRITICAL`) — Exposed table missing `ENABLE ROW LEVEL SECURITY` with client grants active.
2. `RLS_PERMISSIVE_TAUTOLOGY` (`CRITICAL`/`HIGH`) — Permissive tautology (`USING (true)`, `1 = 1`, etc.) without covering `AS RESTRICTIVE` policy.
3. `RLS_INSERT_MISSING_WITH_CHECK` (`HIGH`) — `INSERT` policy omitting `WITH CHECK`.
4. `RLS_USER_METADATA_TRUST` (`HIGH`) — Policy authorizing via client-mutable `user_metadata` / `raw_user_meta_data`.
5. `SECURITY_DEFINER_UNSAFE_RPC` (`CRITICAL`/`HIGH`) — Client-callable `SECURITY DEFINER` function missing `SET search_path` or caller/tenant authorization.
6. `VIEW_MISSING_SECURITY_INVOKER` (`HIGH`) — Exposed view missing `WITH (security_invoker = true)`.
7. `STORAGE_BUCKET_OVEREXPOSED` (`CRITICAL`) — Bucket-only `storage.objects` policy without owner/folder scoping or sensitive bucket marked `public = true`.
8. `SECRET_HARDCODED_OR_CLIENT_EXPOSED` (`CRITICAL`) — Hardcoded service/LLM/payment secrets, credentialed remote Postgres URIs, or `VITE_`/`NEXT_PUBLIC_` privileged env variables (all redacted in reports).
9. `ANON_OPEN_EXPOSURE` (`HIGH`) — Open `anon` write policy, `anon` write access on RLS-disabled table, or explicit `anon EXECUTE` on unsafe `SECURITY DEFINER` RPC.
10. `EDGE_FUNCTION_VERIFY_JWT_DISABLED` (`HIGH`/`CRITICAL`) — Edge Function with `verify_jwt = false` and no webhook signature or manual auth verification.
11. `AI_ENDPOINT_NO_AUTH` (`CRITICAL`) — Server-billed LLM endpoint lacking caller authentication (OWASP API4).
12. `AI_ENDPOINT_UNBOUNDED_COST` (`HIGH`/`MEDIUM`) — Authenticated LLM endpoint missing `req.body.model` allowlist, `max_tokens` cap, or rate-limit/budget guard (OWASP API4).

---

## `.rlsproofignore` & Inline Suppressions

`.rlsproofignore` supports comments, path globs, and rule-scoped patterns:

```gitignore
# Skip seed/archive files
supabase/seed.sql
legacy/**

# Suppress a specific rule on a specific table or path
rule:RLS_DISABLED:public.public_lookup_cache
rule:AI_ENDPOINT_UNBOUNDED_COST:app/api/internal-embed/*
```

Inline suppressions:
- SQL: `-- rlsproof-ignore RLS_DISABLED`
- JS/TS: `// rlsproof-ignore AI_ENDPOINT_UNBOUNDED_COST`

---

## GitHub Action (`action.yml`)

```yaml
name: rlsproof
on: [pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: umut-dpc/rlsproof@v1
        with:
          path: .
          format: sarif
          output: rlsproof-report.sarif
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: rlsproof-report.sarif
```

> Note: The composite GitHub Action is currently verified on Linux (`ubuntu-latest`) runners.

---

## Calibration & Static Scope Limitations

- **Calibration Set:** Evaluated across **12 anonymized open-source Supabase repositories** (**243 SQL migration files**, **2,311 / 2,311 statements parsed = 100.00%** on `node v26.13.1`), yielding **33 flagged findings** with **1/33 (`3.03%`) in-sample false-positive share among flagged findings** (from dynamic `DO $$` `REVOKE`, explicitly surfaced in `UNSUPPORTED / SKIPPED`). This is an in-sample calibration measure rather than an unseen-holdout negative FPR or FN benchmark. Details in [CALIBRATION.md](https://github.com/umut-dpc/rlsproof/blob/main/CALIBRATION.md).
- **Static Scope Limitations:** M2-Lite JS/TS authentication, model-allowlist, and rate-limit/budget checks operate via comment-stripped single-file pattern analysis rather than full inter-procedural data-flow analysis, so custom helper wrappers or middleware in separate files may require `.rlsproofignore` or inline suppression. Dynamic PL/pgSQL (`DO $$`) and non-PostgreSQL extensions outside `libpg-query` grammar are reported under `UNSUPPORTED / SKIPPED`.

## Security & License

- See [SECURITY.md](https://github.com/umut-dpc/rlsproof/blob/main/SECURITY.md) for responsible disclosure.
- Licensed under [MIT](https://github.com/umut-dpc/rlsproof/blob/main/LICENSE).
