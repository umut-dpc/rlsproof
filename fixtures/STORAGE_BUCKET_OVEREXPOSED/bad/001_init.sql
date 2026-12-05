INSERT INTO storage.buckets (id, name, public)
VALUES ('client-invoices', 'client-invoices', true);

CREATE POLICY "client_files_bucket_only"
  ON storage.objects FOR ALL TO authenticated
  USING (bucket_id = 'client-files')
  WITH CHECK (bucket_id = 'client-files');
