DROP POLICY IF EXISTS "invoices_bad_all" ON public.invoices;

CREATE POLICY "invoices_good_all"
  ON public.invoices FOR ALL TO authenticated
  USING (org_id = auth.uid())
  WITH CHECK (org_id = auth.uid());
