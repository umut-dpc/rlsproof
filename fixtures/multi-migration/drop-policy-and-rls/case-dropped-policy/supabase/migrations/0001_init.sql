CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY "invoices_bad_all"
  ON public.invoices FOR ALL TO authenticated
  USING (true)
  WITH CHECK (true);
