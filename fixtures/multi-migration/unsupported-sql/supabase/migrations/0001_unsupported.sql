\restrict some_pg_dump_token

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY "invoices_owner"
  ON public.invoices FOR ALL TO authenticated
  USING (org_id = auth.uid())
  WITH CHECK (org_id = auth.uid());

DO $$
BEGIN
  EXECUTE 'CREATE POLICY dynamic_p ON public.invoices FOR ALL USING (true)';
END
$$;
