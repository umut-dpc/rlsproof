CREATE TABLE public.billing_profiles (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  stripe_customer_id text NOT NULL
);

ALTER TABLE public.billing_profiles ENABLE ROW LEVEL SECURITY;

CREATE POLICY "billing_owner_select"
  ON public.billing_profiles FOR SELECT TO authenticated
  USING (org_id = auth.uid());

CREATE TEMP TABLE scratch_import (
  id integer
);
