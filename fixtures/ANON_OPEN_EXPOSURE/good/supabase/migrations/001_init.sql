CREATE TABLE public.orders (
  id uuid PRIMARY KEY,
  customer_id uuid NOT NULL,
  total_cents integer NOT NULL
);

ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY "orders_authenticated_own"
  ON public.orders FOR ALL TO authenticated
  USING (customer_id = auth.uid())
  WITH CHECK (customer_id = auth.uid());

CREATE TABLE public.catalog_items (
  id uuid PRIMARY KEY,
  slug text NOT NULL
);

ALTER TABLE public.catalog_items ENABLE ROW LEVEL SECURITY;

CREATE POLICY "catalog_anon_select"
  ON public.catalog_items FOR SELECT TO anon
  USING (true);
