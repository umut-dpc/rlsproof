ALTER POLICY "invoices_all"
  ON public.invoices
  USING (org_id = auth.uid())
  WITH CHECK (org_id = auth.uid());
