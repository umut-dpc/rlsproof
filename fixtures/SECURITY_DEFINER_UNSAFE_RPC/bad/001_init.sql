CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.get_org_invoices(p_org_id uuid)
RETURNS SETOF public.invoices
LANGUAGE sql
SECURITY DEFINER
AS $$
  SELECT * FROM public.invoices WHERE org_id = p_org_id;
$$;
