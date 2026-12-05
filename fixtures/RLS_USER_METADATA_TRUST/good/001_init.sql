CREATE TABLE public.admin_settings (
  id uuid PRIMARY KEY,
  setting_key text NOT NULL
);

ALTER TABLE public.admin_settings ENABLE ROW LEVEL SECURITY;

-- app_metadata is server-controlled and MUST NOT be flagged as user_metadata trust
CREATE POLICY "admin_only_via_app_metadata"
  ON public.admin_settings FOR ALL TO authenticated
  USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
  WITH CHECK ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
