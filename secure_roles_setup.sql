-- MAXIM SPIN PRO: trusted role registry and fail-closed transition.
-- Run after supabase_setup.sql and BEFORE user_approval_setup.sql.
-- No client can grant itself a role. Bootstrap the first owner manually in SQL Editor.

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to authenticated;

create table if not exists private.user_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null check (role in ('admin','super_admin')),
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);
alter table private.user_roles enable row level security;
revoke all on private.user_roles from public, anon, authenticated;

create or replace function private.current_user_role()
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select r.role
  from private.user_roles r
  where r.user_id = (select auth.uid())
    and r.is_active = true
  limit 1;
$$;

create or replace function private.is_super_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(private.current_user_role() = 'super_admin', false);
$$;

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(private.current_user_role() in ('admin','super_admin'), false);
$$;

create or replace function public.is_super_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select private.is_super_admin();
$$;

revoke all on function private.current_user_role() from public, anon;
revoke all on function private.is_super_admin() from public, anon;
revoke all on function public.is_admin() from public, anon;
revoke all on function public.is_super_admin() from public, anon;
grant execute on function private.current_user_role() to authenticated;
grant execute on function private.is_super_admin() to authenticated;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_super_admin() to authenticated;

-- Close the permissive starter policies immediately. The next migration installs
-- tenant-scoped policies; until then the tables fail closed for client access.
drop policy if exists "public read participants" on public.participants;
drop policy if exists "admin manage participants" on public.participants;
drop policy if exists "public read gifts" on public.gifts;
drop policy if exists "admin insert gifts" on public.gifts;
drop policy if exists "public read spins" on public.spins;
drop policy if exists "admin insert spins" on public.spins;
drop policy if exists "public read app settings" on public.app_settings;
drop policy if exists "admin manage app settings" on public.app_settings;

revoke all on public.participants, public.gifts, public.spins, public.app_settings from anon;

-- Bootstrap the owner by replacing the email below with the exact ADMIN email
-- already created in Supabase Authentication > Users. Run once in SQL Editor:
-- insert into private.user_roles(user_id, role)
-- select id, 'super_admin' from auth.users
-- where lower(email) = lower('YOUR_ADMIN_EMAIL')
-- on conflict (user_id) do update set role='super_admin', is_active=true;
