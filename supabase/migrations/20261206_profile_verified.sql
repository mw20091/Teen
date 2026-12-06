-- Add an admin-controlled verification flag to profiles.
-- The existing "Admins update profiles" RLS policy in schema.sql restricts
-- profile updates (including this flag) to authenticated Fan Pages admins.
alter table public.profiles
  add column if not exists verified boolean not null default false;

comment on column public.profiles.verified is
  'Set true only by a Fan Pages admin after approving the profile.';
