CREATE TABLE public.orders (
  id uuid PRIMARY KEY,
  customer_id uuid NOT NULL,
  total_cents integer NOT NULL
);

ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY "orders_anon_insert_open"
  ON public.orders FOR INSERT TO anon
  WITH CHECK (true);
