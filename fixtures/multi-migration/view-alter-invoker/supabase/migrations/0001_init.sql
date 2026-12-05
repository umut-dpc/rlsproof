CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE VIEW public.invoice_totals AS
  SELECT org_id, amount_cents FROM public.invoices;
