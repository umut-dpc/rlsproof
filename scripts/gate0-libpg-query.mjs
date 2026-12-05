import { performance } from "node:perf_hooks";
import * as libpg from "libpg-query";

const SAMPLE_MIGRATION = `
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY "invoices_perm_select"
  ON public.invoices FOR SELECT TO authenticated
  USING (true);

CREATE POLICY "invoices_restrictive_tenant"
  ON public.invoices AS RESTRICTIVE FOR ALL TO authenticated
  USING (org_id = auth.uid())
  WITH CHECK (org_id = auth.uid());

CREATE POLICY "invoices_insert_no_check"
  ON public.invoices FOR INSERT TO authenticated
  WITH CHECK (org_id IS NOT NULL);

CREATE POLICY "invoices_insert_missing"
  ON public.invoices FOR INSERT TO anon;

CREATE POLICY "invoices_update_using_only"
  ON public.invoices FOR UPDATE TO authenticated
  USING (org_id = auth.uid());

ALTER POLICY "invoices_perm_select"
  ON public.invoices
  TO authenticated, anon
  USING (org_id = auth.uid());

DROP POLICY IF EXISTS "invoices_insert_missing" ON public.invoices;

CREATE OR REPLACE FUNCTION public.get_org_invoices(p_org_id uuid)
RETURNS SETOF public.invoices
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT * FROM public.invoices WHERE org_id = p_org_id;
$$;

CREATE OR REPLACE FUNCTION public.audit_trigger()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  RETURN NEW;
END;
$$;

ALTER FUNCTION public.get_org_invoices(uuid) SECURITY INVOKER;
DROP FUNCTION IF EXISTS public.audit_trigger();

CREATE VIEW public.invoice_summary WITH (security_invoker = true) AS
  SELECT id, amount_cents FROM public.invoices;

ALTER VIEW public.invoice_summary SET (security_invoker = false);
DROP VIEW IF EXISTS public.invoice_summary;

GRANT SELECT ON public.invoices TO anon;
REVOKE ALL ON public.invoices FROM anon;
REVOKE EXECUTE ON FUNCTION public.get_org_invoices(uuid) FROM PUBLIC, anon, authenticated;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

INSERT INTO storage.buckets (id, name, public)
VALUES ('avatars', 'avatars', true)
ON CONFLICT (id) DO UPDATE SET public = EXCLUDED.public;

DO $$
BEGIN
  EXECUTE 'CREATE POLICY p ON public.invoices FOR ALL USING (true)';
END
$$;

DROP TABLE IF EXISTS public.invoices;
`;

export async function runGate0(verbose = true) {
  const coldStart = performance.now();
  await libpg.loadModule();
  const loadMs = performance.now() - coldStart;

  const parseStart = performance.now();
  const ast = libpg.parseSync(SAMPLE_MIGRATION);
  const firstParseMs = performance.now() - parseStart;

  const warmTimes = [];
  for (let i = 0; i < 5; i++) {
    const t0 = performance.now();
    libpg.parseSync(SAMPLE_MIGRATION);
    warmTimes.push(performance.now() - t0);
  }
  const warmAvgMs = warmTimes.reduce((a, b) => a + b, 0) / warmTimes.length;
  const warmMaxMs = Math.max(...warmTimes);

  const stmts = ast.stmts || [];
  const stmtTypes = stmts.map((s) => Object.keys(s.stmt)[0]);

  if (verbose) {
    console.log("=== Gate 0: libpg-query@18.3.0 on Node", process.version, "===");
    console.log("Exports:", Object.keys(libpg).filter((k) => typeof libpg[k] === "function"));
    console.log(`Cold loadModule(): ${loadMs.toFixed(2)} ms`);
    console.log(`First parseSync(): ${firstParseMs.toFixed(2)} ms`);
    console.log(`Warm parseSync() avg: ${warmAvgMs.toFixed(2)} ms (max: ${warmMaxMs.toFixed(2)} ms)`);
    console.log(`Parsed ${stmts.length} statements:`, stmtTypes);

    // Dump key AST shapes for Step 2 verification
    for (let i = 0; i < stmts.length; i++) {
      const raw = stmts[i];
      const key = Object.keys(raw.stmt)[0];
      const node = raw.stmt[key];
      if (
        key === "CreatePolicyStmt" ||
        key === "AlterPolicyStmt" ||
        key === "GrantStmt" ||
        key === "AlterDefaultPrivilegesStmt" ||
        key === "ViewStmt" ||
        key === "CreateFunctionStmt" ||
        key === "AlterFunctionStmt" ||
        key === "InsertStmt" ||
        key === "DropStmt" ||
        key === "DoStmt" ||
        (key === "AlterTableStmt" && (node.objtype === "OBJECT_VIEW" || node.cmds?.some((c) => c.AlterTableCmd?.subtype)))
      ) {
        console.log(`\n--- [${i}] ${key} (stmt_location=${raw.stmt_location}, stmt_len=${raw.stmt_len}) ---`);
        console.log(JSON.stringify(node, null, 2));
      }
    }
  }

  return {
    nodeVersion: process.version,
    loadMs,
    firstParseMs,
    warmAvgMs,
    warmMaxMs,
    statementCount: stmts.length,
    stmtTypes,
    passed: warmMaxMs < 500 && stmts.length >= 20,
  };
}

if (import.meta.url === `file:///${process.argv[1].replace(/\\/g, "/")}`) {
  const res = await runGate0(true);
  if (!res.passed) {
    console.error("GATE 0 FAILED:", res);
    process.exit(1);
  }
  console.log("\nGATE 0 PASSED (<500ms warm parse target met).");
}
