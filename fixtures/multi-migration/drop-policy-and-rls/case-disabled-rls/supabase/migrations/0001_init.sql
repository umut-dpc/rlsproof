CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
