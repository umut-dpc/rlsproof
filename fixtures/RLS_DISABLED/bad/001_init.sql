CREATE TABLE public.billing_profiles (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  stripe_customer_id text NOT NULL
);
