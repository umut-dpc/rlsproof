ALTER POLICY "invoices_all"
  ON public.invoices
  USING (true)
  WITH CHECK (true);
