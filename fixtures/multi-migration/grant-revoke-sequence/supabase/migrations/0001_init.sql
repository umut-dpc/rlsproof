CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.internal_sync()
RETURNS void
LANGUAGE sql
SECURITY DEFINER
AS $$
  SELECT 1;
$$;
