-- MAXIM SPIN PRO: username signup with owner approval + per-user data isolation
-- Run in Supabase SQL Editor. Requires existing public.is_admin() and public.is_super_admin() RPC helpers.
create extension if not exists pgcrypto;

create table if not exists public.user_approvals (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  status text not null default 'pending' check (status in ('pending','approved','rejected','blocked')),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  rejection_reason text
);
alter table public.user_approvals enable row level security;

drop policy if exists "user reads own approval" on public.user_approvals;
create policy "user reads own approval" on public.user_approvals
 for select to authenticated using (user_id = auth.uid());

drop policy if exists "super admin reviews approvals" on public.user_approvals;
create policy "super admin reviews approvals" on public.user_approvals
 for select to authenticated using (public.is_super_admin());

drop policy if exists "super admin updates approvals" on public.user_approvals;
create policy "super admin updates approvals" on public.user_approvals
 for update to authenticated using (public.is_super_admin()) with check (public.is_super_admin());

create or replace function public.maxim_register_new_user()
returns trigger language plpgsql security definer set search_path = ''
as $$
declare v_username text;
begin
  v_username := lower(coalesce(new.raw_user_meta_data->>'username', split_part(new.email,'@',1)));
  if v_username is null or length(v_username) < 3 or length(v_username) > 24 then
    raise exception 'Invalid MAXIM username';
  end if;
  insert into public.user_approvals(user_id, username, status)
  values(new.id, v_username, 'pending')
  on conflict (user_id) do nothing;
  return new;
end;
$$;

drop trigger if exists maxim_auth_user_pending_approval on auth.users;
create trigger maxim_auth_user_pending_approval
 after insert on auth.users
 for each row execute function public.maxim_register_new_user();

-- Every user's wheel data belongs to their own auth account.
alter table public.participants add column if not exists owner_id uuid references auth.users(id) default auth.uid();
alter table public.gifts add column if not exists owner_id uuid references auth.users(id) default auth.uid();
alter table public.spins add column if not exists owner_id uuid references auth.users(id) default auth.uid();
alter table public.app_settings add column if not exists owner_id uuid references auth.users(id) default auth.uid();

create index if not exists participants_owner_id_idx on public.participants(owner_id);
create index if not exists gifts_owner_id_idx on public.gifts(owner_id);
create index if not exists spins_owner_id_idx on public.spins(owner_id);
create unique index if not exists app_settings_owner_key_uidx on public.app_settings(owner_id, key);

-- Remove every pre-existing policy on tenant tables so no permissive legacy policy can bypass isolation.
do $
declare p record;
begin
  for p in
    select schemaname, tablename, policyname
    from pg_policies
    where schemaname = 'public'
      and tablename in ('participants','gifts','spins','app_settings')
  loop
    execute format('drop policy if exists %I on %I.%I', p.policyname, p.schemaname, p.tablename);
  end loop;
end $;

-- Remove old broad/public policies that exposed everybody's rows.
drop policy if exists "public read participants" on public.participants;
drop policy if exists "admin manage participants" on public.participants;
drop policy if exists "public read gifts" on public.gifts;
drop policy if exists "admin insert gifts" on public.gifts;
drop policy if exists "public read spins" on public.spins;
drop policy if exists "admin insert spins" on public.spins;
drop policy if exists "public read app settings" on public.app_settings;
drop policy if exists "admin manage app settings" on public.app_settings;

-- A pending/rejected/blocked account cannot read or modify any tenant app data.
create or replace function public.maxim_is_approved()
returns boolean language sql stable security definer set search_path = ''
as $
  select exists (
    select 1 from public.user_approvals u
    where u.user_id = auth.uid() and u.status = 'approved'
  );
$;
revoke all on function public.maxim_is_approved() from public;
grant execute on function public.maxim_is_approved() to authenticated;

-- Only approved users can access their own rows. Admins can manage all rows.
drop policy if exists "tenant participants select" on public.participants;
create policy "tenant participants select" on public.participants for select to authenticated
 using ((owner_id = auth.uid() and public.maxim_is_approved()) or public.is_admin());
drop policy if exists "tenant participants insert" on public.participants;
create policy "tenant participants insert" on public.participants for insert to authenticated
 with check (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant participants update" on public.participants;
create policy "tenant participants update" on public.participants for update to authenticated
 using (owner_id = auth.uid() or public.is_admin()) with check (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant participants delete" on public.participants;
create policy "tenant participants delete" on public.participants for delete to authenticated
 using (owner_id = auth.uid() or public.is_admin());

drop policy if exists "tenant gifts select" on public.gifts;
create policy "tenant gifts select" on public.gifts for select to authenticated
 using (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant gifts insert" on public.gifts;
create policy "tenant gifts insert" on public.gifts for insert to authenticated
 with check (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant gifts update" on public.gifts;
create policy "tenant gifts update" on public.gifts for update to authenticated
 using (owner_id = auth.uid() or public.is_admin()) with check (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant gifts delete" on public.gifts;
create policy "tenant gifts delete" on public.gifts for delete to authenticated
 using (owner_id = auth.uid() or public.is_admin());

drop policy if exists "tenant spins select" on public.spins;
create policy "tenant spins select" on public.spins for select to authenticated
 using (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant spins insert" on public.spins;
create policy "tenant spins insert" on public.spins for insert to authenticated
 with check (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant spins update" on public.spins;
create policy "tenant spins update" on public.spins for update to authenticated
 using (owner_id = auth.uid() or public.is_admin()) with check (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant spins delete" on public.spins;
create policy "tenant spins delete" on public.spins for delete to authenticated
 using (owner_id = auth.uid() or public.is_admin());

drop policy if exists "tenant settings select" on public.app_settings;
create policy "tenant settings select" on public.app_settings for select to authenticated
 using (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant settings insert" on public.app_settings;
create policy "tenant settings insert" on public.app_settings for insert to authenticated
 with check (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant settings update" on public.app_settings;
create policy "tenant settings update" on public.app_settings for update to authenticated
 using (owner_id = auth.uid() or public.is_admin()) with check (owner_id = auth.uid() or public.is_admin());
drop policy if exists "tenant settings delete" on public.app_settings;
create policy "tenant settings delete" on public.app_settings for delete to authenticated
 using (owner_id = auth.uid() or public.is_admin());

-- No anonymous reads or writes to private tenant data.
revoke all on public.user_approvals from anon;
revoke all on public.participants, public.gifts, public.spins, public.app_settings from anon;
grant select, update on public.user_approvals to authenticated;
grant select, insert, update, delete on public.participants, public.gifts, public.spins, public.app_settings to authenticated;
