-- Fan Pages initial schema. Run once in Supabase Dashboard > SQL Editor.
-- The browser must use only the publishable key. Never expose a secret/service_role key.

create extension if not exists pgcrypto;

create table if not exists public.user_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('admin'))
);

create table if not exists public.profiles (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 80),
  slug text not null unique check (slug ~ '^[a-z0-9-]{1,50}$'),
  bio text not null default '' check (length(bio) <= 500),
  created_at timestamptz not null default now()
);

create table if not exists public.posts (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid not null references public.profiles(id) on delete cascade,
  caption text not null default '' check (length(caption) <= 1000),
  storage_path text not null,
  media_type text not null check (media_type like 'image/%' or media_type like 'video/%'),
  likes bigint not null default 0 check (likes >= 0),
  comments_count bigint not null default 0 check (comments_count >= 0),
  shares bigint not null default 0 check (shares >= 0),
  views_start bigint not null default 0 check (views_start >= 0),
  views_target bigint not null default 0 check (views_target >= 0),
  duration_hours numeric(10,2) not null default 6 check (duration_hours > 0 and duration_hours <= 8760),
  views_started_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

create index if not exists posts_profile_created_idx on public.posts(profile_id, created_at desc);

create or replace function public.is_fanpages_admin()
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.user_roles
    where user_id = (select auth.uid()) and role = 'admin'
  );
$$;
revoke all on function public.is_fanpages_admin() from public;
grant execute on function public.is_fanpages_admin() to authenticated;

alter table public.user_roles enable row level security;
alter table public.profiles enable row level security;
alter table public.posts enable row level security;

drop policy if exists "Users can read their own role" on public.user_roles;
create policy "Users can read their own role" on public.user_roles
  for select to authenticated using (user_id = (select auth.uid()) or public.is_fanpages_admin());

drop policy if exists "Profiles are public" on public.profiles;
create policy "Profiles are public" on public.profiles for select to anon, authenticated using (true);
drop policy if exists "Admins create profiles" on public.profiles;
create policy "Admins create profiles" on public.profiles for insert to authenticated with check (public.is_fanpages_admin());
drop policy if exists "Admins update profiles" on public.profiles;
create policy "Admins update profiles" on public.profiles for update to authenticated using (public.is_fanpages_admin()) with check (public.is_fanpages_admin());
drop policy if exists "Admins delete profiles" on public.profiles;
create policy "Admins delete profiles" on public.profiles for delete to authenticated using (public.is_fanpages_admin());

drop policy if exists "Posts are public" on public.posts;
create policy "Posts are public" on public.posts for select to anon, authenticated using (true);
drop policy if exists "Admins create posts" on public.posts;
create policy "Admins create posts" on public.posts for insert to authenticated with check (public.is_fanpages_admin());
drop policy if exists "Admins update posts" on public.posts;
create policy "Admins update posts" on public.posts for update to authenticated using (public.is_fanpages_admin()) with check (public.is_fanpages_admin());
drop policy if exists "Admins delete posts" on public.posts;
create policy "Admins delete posts" on public.posts for delete to authenticated using (public.is_fanpages_admin());

grant select on public.profiles, public.posts to anon, authenticated;
grant insert, update, delete on public.profiles, public.posts to authenticated;
grant select on public.user_roles to authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('fan-media', 'fan-media', true, 104857600, array['image/jpeg','image/png','image/gif','image/webp','video/mp4','video/webm','video/quicktime'])
on conflict (id) do update set public = excluded.public, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Public can view fan media" on storage.objects;
create policy "Public can view fan media" on storage.objects for select to anon, authenticated using (bucket_id = 'fan-media');
drop policy if exists "Admins upload fan media" on storage.objects;
create policy "Admins upload fan media" on storage.objects for insert to authenticated with check (bucket_id = 'fan-media' and public.is_fanpages_admin());
drop policy if exists "Admins update fan media" on storage.objects;
create policy "Admins update fan media" on storage.objects for update to authenticated using (bucket_id = 'fan-media' and public.is_fanpages_admin()) with check (bucket_id = 'fan-media' and public.is_fanpages_admin());
drop policy if exists "Admins delete fan media" on storage.objects;
create policy "Admins delete fan media" on storage.objects for delete to authenticated using (bucket_id = 'fan-media' and public.is_fanpages_admin());

-- Bootstrap admin after running this file and creating your account in the app.
-- Replace the email below with the email used to sign up, then run this separately:
-- insert into public.user_roles (user_id, role)
-- select id, 'admin' from auth.users where lower(email) = lower('YOUR-EMAIL@example.com')
-- on conflict (user_id) do update set role = excluded.role;
