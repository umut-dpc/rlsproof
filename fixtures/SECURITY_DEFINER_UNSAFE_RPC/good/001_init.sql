CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  user_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

-- @all Lock #3 Case A: Trigger function returning trigger is not client-callable RPC
CREATE OR REPLACE FUNCTION public.audit_invoice_trigger()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  RETURN NEW;
END;
$$;

-- @all Lock #3 Case B: Properly pinned search_path + auth.uid() membership guard
CREATE OR REPLACE FUNCTION public.get_my_invoices()
RETURNS SETOF public.invoices
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT * FROM public.invoices WHERE user_id = auth.uid();
$$;

-- @all Lock #3 Case C: Revoked from PUBLIC and restricted to service_role
CREATE OR REPLACE FUNCTION public.internal_reconcile()
RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT 1;
$$;

REVOKE EXECUTE ON FUNCTION public.internal_reconcile() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.internal_reconcile() TO service_role;
