CREATE TABLE public.notes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  body text NOT NULL
);

ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;

-- @all Lock #1: UPDATE and ALL without WITH CHECK inherit USING in PostgreSQL; MUST NOT false-positive.
CREATE POLICY "notes_update_inherits_using"
  ON public.notes FOR UPDATE TO authenticated
  USING (user_id = auth.uid());

CREATE POLICY "notes_all_inherits_using"
  ON public.notes FOR ALL TO authenticated
  USING (user_id = auth.uid());

CREATE POLICY "notes_insert_checked"
  ON public.notes FOR INSERT TO authenticated
  WITH CHECK (user_id = auth.uid());
