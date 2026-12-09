-- MAXIM SPIN PRO: guarded tenant isolation upgrade for the EXISTING production schema.
-- Based on production_upgrade_preflight.sql and the owner's explicit confirmation:
-- all legacy participants, gifts, spins and app_settings belong to the one existing ADMIN.
--
-- IMPORTANT:
-- 1) Take a Supabase project backup before running this migration.
-- 2) Run this file ONCE in Supabase SQL Editor as the database owner.
-- 3) This migration is transactional. Any failed guard rolls back all its changes.
-- 4) It preserves legacy rows and snapshots them in the private schema before mutation.
-- 5) It does not create/delete Auth users or reveal secrets.
-- 6) Do not run the older secure_roles_setup.sql, user_approval_setup.sql or
--    live_display_policy_hardening.sql after this migration; this file replaces
--    their setup for this already-existing production database.

begin;

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to authenticated;
alter default privileges in schema private revoke all on tables from public,anon,authenticated;

do $$
declare
  v_owner uuid := '4b46c366-0965-4a48-823e-9060b28bbd2e'::uuid;
  v_count bigint;
  v_table text;
  v_col_type text;
  v_has_conflict boolean;
  v_policy record;
begin
  -- Fail closed if the owner UUID discovered in the current SUPER ADMIN
  -- function is not an existing Supabase Auth user.
  if not exists (select 1 from auth.users where id = v_owner) then
    raise exception 'MAXIM upgrade stopped: the existing SUPER ADMIN UUID is not present in auth.users. Verify the owner account before continuing.';
  end if;

  -- The narrow token RPC relies on PostgreSQL's built-in SHA-256 bytea function.
  if to_regprocedure('public.digest(bytea,text)') is null then
    raise exception 'MAXIM upgrade stopped: public.digest(bytea,text) is unavailable on this database.';
  end if;

  -- Required legacy tables must exist. Do not create empty replacements.
  foreach v_table in array array['participants','gifts','spins','app_settings','user_roles'] loop
    if to_regclass(format('public.%I',v_table)) is null then
      raise exception 'MAXIM upgrade stopped: required legacy table public.% is missing.',v_table;
    end if;
  end loop;

  -- Required columns used by the current UI must be present; do not guess at
  -- an incompatible legacy schema.
  if not exists(select 1 from information_schema.columns where table_schema='public' and table_name='participants' and column_name='name')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='participants' and column_name='tiktok_id')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='participants' and column_name='avatar_url')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='participants' and column_name='created_at')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='gifts' and column_name='sender')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='gifts' and column_name='gift_name')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='gifts' and column_name='quantity')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='gifts' and column_name='created_at')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='spins' and column_name='winner_name')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='spins' and column_name='created_at')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='app_settings' and column_name='key')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='app_settings' and column_name='value')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='user_roles' and column_name='user_id')
     or not exists(select 1 from information_schema.columns where table_schema='public' and table_name='user_roles' and column_name='role') then
    raise exception 'MAXIM upgrade stopped: one or more required legacy columns are missing. Review the preflight output before proceeding.';
  end if;

  -- Never silently take ownership of rows already assigned to another tenant.
  foreach v_table in array array['participants','gifts','spins'] loop
    select data_type into v_col_type
    from information_schema.columns
    where table_schema='public' and table_name=v_table and column_name='owner_id';

    if v_col_type is not null and v_col_type <> 'uuid' then
      raise exception 'MAXIM upgrade stopped: public.%.owner_id exists but is not UUID.',v_table;
    end if;

    if v_col_type='uuid' then
      execute format(
        'select exists(select 1 from public.%I where owner_id is not null and owner_id <> $1)',
        v_table
      ) into v_has_conflict using v_owner;
      if v_has_conflict then
        raise exception 'MAXIM upgrade stopped: public.% already contains rows owned by a different account. Review before migrating.',v_table;
      end if;
    end if;
  end loop;

  -- Immutable pre-upgrade snapshots in the non-exposed private schema.
  create table if not exists private.maxim_upgrade_20261209_manifest (
    table_name text primary key,
    row_count bigint not null,
    captured_at timestamptz not null default now()
  );

  foreach v_table in array array['participants','gifts','spins','app_settings','user_roles'] loop
    execute format(
      'create table if not exists private.%I as select * from public.%I',
      'maxim_upgrade_20261209_' || v_table || '_backup',v_table
    );
    execute format('select count(*) from public.%I',v_table) into v_count;
    insert into private.maxim_upgrade_20261209_manifest(table_name,row_count)
    values(v_table,v_count)
    on conflict(table_name) do nothing;
  end loop;

  -- Preserve the one legacy role table as a locked historical record.
  -- New authorization reads ONLY private.user_roles.
  for v_policy in
    select policyname from pg_policies
    where schemaname='public' and tablename='user_roles'
  loop
    execute format('drop policy if exists %I on public.user_roles',v_policy.policyname);
  end loop;
  alter table public.user_roles enable row level security;
  revoke all on public.user_roles from public, anon, authenticated;
  alter table public.user_roles alter column role drop default;

  -- Add tenant ownership columns without a volatile default. Backfill only
  -- after the owner guard above, then enforce NOT NULL and auth.uid() defaults.
  alter table public.participants add column if not exists owner_id uuid;
  alter table public.gifts add column if not exists owner_id uuid;
  alter table public.spins add column if not exists owner_id uuid;

  update public.participants set owner_id=v_owner where owner_id is null;
  update public.gifts set owner_id=v_owner where owner_id is null;
  update public.spins set owner_id=v_owner where owner_id is null;

  alter table public.participants alter column owner_id set default auth.uid();
  alter table public.gifts alter column owner_id set default auth.uid();
  alter table public.spins alter column owner_id set default auth.uid();

  alter table public.participants alter column owner_id set not null;
  alter table public.gifts alter column owner_id set not null;
  alter table public.spins alter column owner_id set not null;

  if not exists (select 1 from pg_constraint where conname='participants_owner_id_fkey' and conrelid='public.participants'::regclass) then
    alter table public.participants add constraint participants_owner_id_fkey
      foreign key(owner_id) references auth.users(id) on delete cascade;
  end if;
  if not exists (select 1 from pg_constraint where conname='gifts_owner_id_fkey' and conrelid='public.gifts'::regclass) then
    alter table public.gifts add constraint gifts_owner_id_fkey
      foreign key(owner_id) references auth.users(id) on delete cascade;
  end if;
  if not exists (select 1 from pg_constraint where conname='spins_owner_id_fkey' and conrelid='public.spins'::regclass) then
    alter table public.spins add constraint spins_owner_id_fkey
      foreign key(owner_id) references auth.users(id) on delete cascade;
  end if;

  -- Columns expected by the current application and MODE 3. Normalize nullable
  -- legacy variants before enforcing defaults and NOT NULL.
  alter table public.participants add column if not exists coin_balance integer;
  alter table public.gifts add column if not exists coin_value integer;
  alter table public.spins add column if not exists is_prank boolean;

  update public.participants set coin_balance=0 where coin_balance is null;
  update public.gifts set coin_value=0 where coin_value is null;
  update public.spins set is_prank=false where is_prank is null;

  alter table public.participants alter column coin_balance set default 0;
  alter table public.participants alter column coin_balance set not null;
  alter table public.gifts alter column coin_value set default 0;
  alter table public.gifts alter column coin_value set not null;
  alter table public.spins alter column is_prank set default false;
  alter table public.spins alter column is_prank set not null;

  if not exists (select 1 from pg_constraint where conname='participants_coin_balance_nonnegative' and conrelid='public.participants'::regclass) then
    alter table public.participants add constraint participants_coin_balance_nonnegative check (coin_balance >= 0);
  end if;
  if not exists (select 1 from pg_constraint where conname='gifts_coin_value_nonnegative' and conrelid='public.gifts'::regclass) then
    alter table public.gifts add constraint gifts_coin_value_nonnegative check (coin_value >= 0);
  end if;

  -- Create the trusted role registry. Only the already-confirmed owner is
  -- promoted; legacy public role rows are not blindly copied into trusted roles.
  create table if not exists private.user_roles (
    user_id uuid primary key references auth.users(id) on delete cascade,
    role text not null check (role in ('admin','super_admin')),
    is_active boolean not null default true,
    created_at timestamptz not null default now()
  );
  if not exists(select 1 from information_schema.columns where table_schema='private' and table_name='user_roles' and column_name='user_id')
     or not exists(select 1 from information_schema.columns where table_schema='private' and table_name='user_roles' and column_name='role')
     or not exists(select 1 from information_schema.columns where table_schema='private' and table_name='user_roles' and column_name='is_active') then
    raise exception 'MAXIM upgrade stopped: private.user_roles exists with an incompatible schema.';
  end if;
  alter table private.user_roles enable row level security;
  revoke all on private.user_roles from public, anon, authenticated;
  insert into private.user_roles(user_id,role,is_active)
  values(v_owner,'super_admin',true)
  on conflict(user_id) do update set role='super_admin',is_active=true;

  if (select count(*) from private.user_roles where role='super_admin' and is_active) <> 1 then
    raise exception 'MAXIM upgrade stopped: expected exactly one active SUPER ADMIN after bootstrap.';
  end if;

  -- Username approval table and trigger for future signups.
  create table if not exists public.user_approvals (
    user_id uuid primary key references auth.users(id) on delete cascade,
    username text not null unique,
    status text not null default 'pending'
      check(status in ('pending','approved','rejected','blocked')),
    created_at timestamptz not null default now(),
    reviewed_at timestamptz,
    rejection_reason text
  );
  alter table public.user_approvals enable row level security;

  -- Existing non-owner Auth accounts, if any, start pending. Generated
  -- usernames are deterministic and unique; these do not grant ADMIN access.
  insert into public.user_approvals(user_id,username,status)
  select u.id,
    left(
      regexp_replace(
        coalesce(nullif(lower(u.raw_user_meta_data->>'username'),''),nullif(split_part(coalesce(u.email,''),'@',1),''),'user'),
        '[^a-z0-9_]','_','g'
      ),13
    ) || '_' || substr(u.id::text,1,10),
    'pending'
  from auth.users u
  where u.id <> v_owner
  on conflict(user_id) do nothing;

  create or replace function public.maxim_register_new_user()
  returns trigger
  language plpgsql
  security definer
  set search_path=''
  as $function$
  declare
    v_username text;
  begin
    v_username := lower(coalesce(
      new.raw_user_meta_data->>'username',
      split_part(coalesce(new.email,''),'@',1),
      ''
    ));
    if v_username !~ '^[a-z0-9_]{3,24}$' then
      v_username := 'user_' || substr(new.id::text,1,12);
    end if;
    insert into public.user_approvals(user_id,username,status)
    values(new.id,v_username,'pending')
    on conflict(user_id) do nothing;
    return new;
  end;
  $function$;

  drop trigger if exists maxim_auth_user_pending_approval on auth.users;
  create trigger maxim_auth_user_pending_approval
    after insert on auth.users
    for each row execute function public.maxim_register_new_user();
  revoke all on function public.maxim_register_new_user() from public,anon,authenticated;

  -- Per-tenant settings. Preserve all legacy global settings for the owner.
  create table if not exists public.admin_app_settings (
    owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
    key text not null,
    value jsonb not null default '{}'::jsonb,
    updated_at timestamptz not null default now(),
    primary key(owner_id,key)
  );
  create table if not exists public.user_app_settings (
    owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
    key text not null,
    value jsonb not null default '{}'::jsonb,
    updated_at timestamptz not null default now(),
    primary key(owner_id,key)
  );
  alter table public.admin_app_settings enable row level security;
  alter table public.user_app_settings enable row level security;

  insert into public.admin_app_settings(owner_id,key,value,updated_at)
  select v_owner,key,value,updated_at from public.app_settings
  on conflict(owner_id,key) do update
    set value=excluded.value,updated_at=excluded.updated_at;

  -- Token-based LIVE DISPLAY table; no direct client access.
  create table if not exists public.display_shares (
    owner_id uuid primary key references auth.users(id) on delete cascade,
    token_hash text not null unique,
    is_active boolean not null default true,
    created_at timestamptz not null default now(),
    revoked_at timestamptz
  );
  alter table public.display_shares enable row level security;
  revoke all on public.display_shares from public,anon,authenticated;

  -- Remove all old/permissive policies from affected tables before installing
  -- a strict allowlist. This is transactional and does not remove any rows.
  for v_policy in
    select schemaname,tablename,policyname
    from pg_policies
    where schemaname='public'
      and tablename in (
        'participants','gifts','spins','app_settings',
        'admin_app_settings','user_app_settings','user_approvals'
      )
  loop
    execute format('drop policy if exists %I on %I.%I',
      v_policy.policyname,v_policy.schemaname,v_policy.tablename);
  end loop;

  alter table public.participants enable row level security;
  alter table public.gifts enable row level security;
  alter table public.spins enable row level security;
  alter table public.app_settings enable row level security;

  -- No anonymous direct table reads. Authenticated reads/writes are still
  -- constrained by RLS and owner_id.
  revoke all on public.participants,public.gifts,public.spins,
    public.app_settings,public.admin_app_settings,public.user_app_settings,
    public.user_approvals from public,anon,authenticated;
  grant select,insert,update,delete on public.participants,public.gifts,public.spins,
    public.admin_app_settings,public.user_app_settings to authenticated;
  grant select,update on public.user_approvals to authenticated;

  -- Trusted role helpers. SECURITY DEFINER is required so RLS can query the
  -- private role table without exposing it to client SQL.
  create or replace function private.current_user_role()
  returns text language sql stable security definer set search_path=''
  as $function$
    select r.role from private.user_roles r
    where r.user_id=(select auth.uid()) and r.is_active=true
    limit 1;
  $function$;

  create or replace function private.is_super_admin()
  returns boolean language sql stable security definer set search_path=''
  as $function$
    select coalesce(private.current_user_role()='super_admin',false);
  $function$;

  create or replace function private.is_admin()
  returns boolean language sql stable security definer set search_path=''
  as $function$
    select coalesce(private.current_user_role() in ('admin','super_admin'),false);
  $function$;

  create or replace function public.is_admin()
  returns boolean language sql stable security definer set search_path=''
  as $function$
    select private.is_admin();
  $function$;

  create or replace function public.is_super_admin()
  returns boolean language sql stable security definer set search_path=''
  as $function$
    select private.is_super_admin();
  $function$;

  create or replace function public.maxim_is_approved()
  returns boolean language sql stable security definer set search_path=''
  as $function$
    select exists(
      select 1 from public.user_approvals u
      where u.user_id=(select auth.uid()) and u.status='approved'
    );
  $function$;

  revoke all on function private.current_user_role() from public,anon;
  revoke all on function private.is_super_admin() from public,anon;
  revoke all on function private.is_admin() from public,anon;
  revoke all on function public.is_admin() from public,anon;
  revoke all on function public.is_super_admin() from public,anon;
  revoke all on function public.maxim_is_approved() from public,anon;
  grant execute on function private.current_user_role() to authenticated;
  grant execute on function private.is_super_admin() to authenticated;
  grant execute on function private.is_admin() to authenticated;
  grant execute on function public.is_admin() to authenticated;
  grant execute on function public.is_super_admin() to authenticated;
  grant execute on function public.maxim_is_approved() to authenticated;

  -- Exact tenant policies: 4 commands per tenant table.
  create policy "tenant participants select" on public.participants for select to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant participants insert" on public.participants for insert to authenticated
    with check ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant participants update" on public.participants for update to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin())
    with check ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant participants delete" on public.participants for delete to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());

  create policy "tenant gifts select" on public.gifts for select to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant gifts insert" on public.gifts for insert to authenticated
    with check ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant gifts update" on public.gifts for update to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin())
    with check ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant gifts delete" on public.gifts for delete to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());

  create policy "tenant spins select" on public.spins for select to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant spins insert" on public.spins for insert to authenticated
    with check ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant spins update" on public.spins for update to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin())
    with check ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
  create policy "tenant spins delete" on public.spins for delete to authenticated
    using ((owner_id=(select auth.uid()) and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());

  create policy "approval owner or super admin reads" on public.user_approvals for select to authenticated
    using (user_id=(select auth.uid()) or private.is_super_admin());
  create policy "super admin updates approvals" on public.user_approvals for update to authenticated
    using (private.is_super_admin()) with check (private.is_super_admin());

  create policy "tenant admin settings select" on public.admin_app_settings for select to authenticated
    using ((owner_id=(select auth.uid()) and public.is_admin()) or private.is_super_admin());
  create policy "tenant admin settings insert" on public.admin_app_settings for insert to authenticated
    with check ((owner_id=(select auth.uid()) and public.is_admin()) or private.is_super_admin());
  create policy "tenant admin settings update" on public.admin_app_settings for update to authenticated
    using ((owner_id=(select auth.uid()) and public.is_admin()) or private.is_super_admin())
    with check ((owner_id=(select auth.uid()) and public.is_admin()) or private.is_super_admin());
  create policy "tenant admin settings delete" on public.admin_app_settings for delete to authenticated
    using ((owner_id=(select auth.uid()) and public.is_admin()) or private.is_super_admin());

  create policy "tenant user settings select" on public.user_app_settings for select to authenticated
    using (owner_id=(select auth.uid()) and public.maxim_is_approved());
  create policy "tenant user settings insert" on public.user_app_settings for insert to authenticated
    with check (owner_id=(select auth.uid()) and public.maxim_is_approved());
  create policy "tenant user settings update" on public.user_app_settings for update to authenticated
    using (owner_id=(select auth.uid()) and public.maxim_is_approved())
    with check (owner_id=(select auth.uid()) and public.maxim_is_approved());
  create policy "tenant user settings delete" on public.user_app_settings for delete to authenticated
    using (owner_id=(select auth.uid()) and public.maxim_is_approved());

  -- MODE 3 functions use the caller's JWT and tenant-scoped table policies.
  create or replace function public.maxim_record_gift(
    p_sender text,p_tiktok_id text,p_gift_name text,p_quantity integer,p_coin_value integer
  ) returns void language plpgsql set search_path=''
  as $function$
  declare v_participant_id uuid;
  begin
    if auth.uid() is null then raise exception 'Authentication required'; end if;
    if coalesce(trim(p_sender),'')='' or coalesce(trim(p_gift_name),'')='' then
      raise exception 'Sender and gift name are required';
    end if;
    if coalesce(trim(p_tiktok_id),'')='' then raise exception 'TikTok ID is required'; end if;
    if p_quantity is null or p_quantity<1 or p_coin_value is null or p_coin_value<1 then
      raise exception 'Quantity and coin value must be positive';
    end if;

    select id into v_participant_id
    from public.participants
    where owner_id=auth.uid() and lower(trim(tiktok_id))=lower(trim(p_tiktok_id))
    order by created_at asc limit 1;

    if v_participant_id is null then
      insert into public.participants(name,tiktok_id,coin_balance,owner_id)
      values(trim(p_sender),trim(p_tiktok_id),p_coin_value,auth.uid())
      returning id into v_participant_id;
    else
      update public.participants
      set coin_balance=coin_balance+p_coin_value
      where id=v_participant_id and owner_id=auth.uid();
    end if;

    insert into public.gifts(sender,tiktok_id,gift_name,quantity,coin_value,owner_id)
    values(trim(p_sender),trim(p_tiktok_id),trim(p_gift_name),p_quantity,p_coin_value,auth.uid());
  end;
  $function$;

  create or replace function public.maxim_complete_mode3_spin(
    p_participant_id uuid,p_winner_name text
  ) returns integer language plpgsql set search_path=''
  as $function$
  declare v_remaining integer;
  begin
    if auth.uid() is null then raise exception 'Authentication required'; end if;
    if coalesce(trim(p_winner_name),'')='' then raise exception 'Winner name is required'; end if;

    update public.participants
    set coin_balance=coin_balance-10
    where id=p_participant_id and owner_id=auth.uid() and coin_balance>=10
    returning coin_balance into v_remaining;

    if v_remaining is null then
      raise exception 'Participant not found or fewer than 10 coins remain';
    end if;

    insert into public.spins(winner_name,is_prank,owner_id)
    values(trim(p_winner_name),false,auth.uid());
    return v_remaining;
  end;
  $function$;

  revoke all on function public.maxim_record_gift(text,text,text,integer,integer) from public,anon;
  revoke all on function public.maxim_complete_mode3_spin(uuid,text) from public,anon;
  grant execute on function public.maxim_record_gift(text,text,text,integer,integer) to authenticated;
  grant execute on function public.maxim_complete_mode3_spin(uuid,text) to authenticated;

  -- LIVE DISPLAY: only a high-entropy token hash is stored. The anon role can
  -- execute the narrow RPC but cannot read any underlying tenant table.
  create or replace function public.maxim_create_display_share()
  returns text language plpgsql security definer set search_path=''
  as $function$
  declare v_token text;
  begin
    if auth.uid() is null or not public.is_admin() then
      raise exception 'ADMIN access required';
    end if;
    v_token :=
      replace(pg_catalog.gen_random_uuid()::text,'-','') ||
      replace(pg_catalog.gen_random_uuid()::text,'-','') ||
      replace(pg_catalog.gen_random_uuid()::text,'-','') ||
      replace(pg_catalog.gen_random_uuid()::text,'-','');
    insert into public.display_shares(owner_id,token_hash,is_active,created_at,revoked_at)
    values(auth.uid(),encode(public.digest(convert_to(v_token,'UTF8'),'sha256'),'hex'),true,now(),null)
    on conflict(owner_id) do update
      set token_hash=excluded.token_hash,is_active=true,created_at=now(),revoked_at=null;
    return v_token;
  end;
  $function$;

  create or replace function public.maxim_revoke_display_share()
  returns boolean language plpgsql security definer set search_path=''
  as $function$
  begin
    if auth.uid() is null or not public.is_admin() then
      raise exception 'ADMIN access required';
    end if;
    update public.display_shares set is_active=false,revoked_at=now()
    where owner_id=auth.uid();
    return found;
  end;
  $function$;

  create or replace function public.maxim_get_display_data(p_token text)
  returns jsonb language plpgsql stable security definer set search_path=''
  as $function$
  declare v_owner uuid; v_result jsonb;
  begin
    if p_token is null or length(p_token)<32 or length(p_token)>128 then
      return jsonb_build_object('valid',false,'reason','invalid_token');
    end if;

    select owner_id into v_owner
    from public.display_shares
    where token_hash=encode(public.digest(convert_to(p_token,'UTF8'),'sha256'),'hex')
      and is_active=true;

    if v_owner is null then
      return jsonb_build_object('valid',false,'reason','revoked_or_invalid');
    end if;

    select jsonb_build_object(
      'valid',true,
      'participants',coalesce((
        select jsonb_agg(jsonb_build_object(
          'id',p.id,'name',p.name,'avatar_url',p.avatar_url,'coin_balance',p.coin_balance
        ) order by p.created_at asc)
        from public.participants p where p.owner_id=v_owner
      ),'[]'::jsonb),
      'spins',coalesce((
        select jsonb_agg(jsonb_build_object(
          'winner_name',recent.winner_name,'is_prank',recent.is_prank,'created_at',recent.created_at
        ) order by recent.created_at desc)
        from (
          select s.winner_name,s.is_prank,s.created_at
          from public.spins s where s.owner_id=v_owner
          order by s.created_at desc limit 100
        ) recent
      ),'[]'::jsonb),
      'theme',coalesce((
        select a.value from public.admin_app_settings a
        where a.owner_id=v_owner and a.key='wheel_theme' limit 1
      ),'{}'::jsonb),
      'spin_mode',coalesce((
        select a.value->>'mode' from public.admin_app_settings a
        where a.owner_id=v_owner and a.key='spin_mode' limit 1
      ),'mode1')
    ) into v_result;
    return v_result;
  end;
  $function$;

  revoke all on function public.maxim_create_display_share() from public,anon;
  revoke all on function public.maxim_revoke_display_share() from public,anon;
  revoke all on function public.maxim_get_display_data(text) from public;
  grant execute on function public.maxim_create_display_share() to authenticated;
  grant execute on function public.maxim_revoke_display_share() to authenticated;
  grant execute on function public.maxim_get_display_data(text) to anon,authenticated;

  -- Lock down the legacy global settings table after copying its rows.
  revoke all on public.app_settings from public,anon,authenticated;

  -- Realtime for the tenant settings used by the browser app.
  if exists(select 1 from pg_publication where pubname='supabase_realtime') then
    foreach v_table in array array['participants','gifts','spins','admin_app_settings','user_app_settings'] loop
      if not exists(
        select 1 from pg_publication_tables
        where pubname='supabase_realtime' and schemaname='public' and tablename=v_table
      ) then
        execute format('alter publication supabase_realtime add table public.%I',v_table);
      end if;
    end loop;
  end if;

  -- Verify exact row counts against the pre-upgrade snapshots. No legacy row
  -- may disappear during tenant ownership or settings migration.
  if (select count(*) from public.participants) <>
       (select row_count from private.maxim_upgrade_20261209_manifest where table_name='participants')
     or (select count(*) from public.gifts) <>
       (select row_count from private.maxim_upgrade_20261209_manifest where table_name='gifts')
     or (select count(*) from public.spins) <>
       (select row_count from private.maxim_upgrade_20261209_manifest where table_name='spins')
     or (select count(*) from public.app_settings) <>
       (select row_count from private.maxim_upgrade_20261209_manifest where table_name='app_settings')
     or (select count(*) from public.user_roles) <>
       (select row_count from private.maxim_upgrade_20261209_manifest where table_name='user_roles')
     or (select count(*) from public.admin_app_settings where owner_id=v_owner) <
       (select row_count from private.maxim_upgrade_20261209_manifest where table_name='app_settings') then
    raise exception 'MAXIM upgrade stopped: legacy row-count preservation check failed.';
  end if;

  -- Final data-integrity assertions: all legacy rows belong to the confirmed owner.
  if exists(select 1 from public.participants where owner_id is distinct from v_owner)
     or exists(select 1 from public.gifts where owner_id is distinct from v_owner)
     or exists(select 1 from public.spins where owner_id is distinct from v_owner) then
    raise exception 'MAXIM upgrade stopped: final owner_id verification failed.';
  end if;

  if (select count(*) from pg_policies where schemaname='public' and tablename='participants') <> 4
     or (select count(*) from pg_policies where schemaname='public' and tablename='gifts') <> 4
     or (select count(*) from pg_policies where schemaname='public' and tablename='spins') <> 4 then
    raise exception 'MAXIM upgrade stopped: expected exactly four tenant policies per core table.';
  end if;

  create unique index if not exists maxim_one_active_super_admin
    on private.user_roles ((role))
    where role='super_admin' and is_active=true;

  create index if not exists participants_owner_created_idx
    on public.participants(owner_id,created_at);
  create index if not exists gifts_owner_created_idx
    on public.gifts(owner_id,created_at desc);
  create index if not exists spins_owner_created_idx
    on public.spins(owner_id,created_at desc);
  create index if not exists user_approvals_status_created_idx
    on public.user_approvals(status,created_at);

end;
$$;

commit;

-- Post-commit read-only verification. Expected:
-- participants=3, spins=21 (or current counts if changed before migration),
-- owner_id NULL count=0 on all tenant tables,
-- exactly 12 tenant policies, one active private SUPER ADMIN,
-- no anon SELECT on participants/gifts/spins/app_settings.
select 'participants' as table_name,count(*) as total_rows,
       count(*) filter(where owner_id is null) as null_owner_rows
from public.participants
union all
select 'gifts',count(*),count(*) filter(where owner_id is null) from public.gifts
union all
select 'spins',count(*),count(*) filter(where owner_id is null) from public.spins;

select count(*) as active_super_admins
from private.user_roles where role='super_admin' and is_active=true;

select tablename,policyname,cmd,roles,qual,with_check
from pg_policies
where schemaname='public'
  and tablename in ('participants','gifts','spins')
order by tablename,policyname;

select table_name,
       has_table_privilege('anon',format('public.%I',table_name),'SELECT') as anon_select
from (values('participants'),('gifts'),('spins'),('app_settings')) t(table_name);
