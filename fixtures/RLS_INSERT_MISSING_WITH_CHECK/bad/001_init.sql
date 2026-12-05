CREATE TABLE public.notes (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  body text NOT NULL
);

ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY "notes_insert_unconstrained"
  ON public.notes FOR INSERT TO authenticated;
