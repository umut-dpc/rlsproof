INSERT INTO storage.buckets (id, name, public)
VALUES ('avatars', 'avatars', true), ('client-files', 'client-files', false);

CREATE POLICY "avatars_public_select"
  ON storage.objects FOR SELECT TO anon, authenticated
  USING (bucket_id = 'avatars');

CREATE POLICY "client_files_folder_owner"
  ON storage.objects FOR ALL TO authenticated
  USING (
    bucket_id = 'client-files'
    AND (storage.foldername(name))[1] = auth.uid()::text
  )
  WITH CHECK (
    bucket_id = 'client-files'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );
