CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY "invoices_open_all"
  ON public.invoices FOR ALL TO authenticated
  USING (true)
  WITH CHECK (true);
