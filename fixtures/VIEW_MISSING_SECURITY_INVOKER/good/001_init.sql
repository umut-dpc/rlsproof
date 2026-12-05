CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE VIEW public.public_invoice_summary
  WITH (security_invoker = true) AS
  SELECT id, amount_cents FROM public.invoices;
