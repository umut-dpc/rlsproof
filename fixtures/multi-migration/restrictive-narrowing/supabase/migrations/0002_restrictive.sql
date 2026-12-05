CREATE POLICY "invoices_restrictive_tenant"
  ON public.invoices AS RESTRICTIVE FOR ALL TO authenticated
  USING (org_id = auth.uid())
  WITH CHECK (org_id = auth.uid());
