CREATE TABLE public.products (
  id uuid PRIMARY KEY,
  slug text NOT NULL,
  title text NOT NULL
);

ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;

-- Intentional public catalog read policy on non-sensitive table
CREATE POLICY "products_public_read"
  ON public.products FOR SELECT TO anon, authenticated
  USING (true);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY "invoices_tenant_all"
  ON public.invoices FOR ALL TO authenticated
  USING (org_id = auth.uid())
  WITH CHECK (org_id = auth.uid());
