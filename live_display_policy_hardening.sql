-- MAXIM SPIN PRO: remove legacy broad admin/live-read policies safely.
-- Run ONLY after database_security_audit.sql and only when the guard checks pass.
-- Current LIVE DISPLAY reads through maxim_get_display_data(token), a SECURITY DEFINER RPC.
-- This migration does not delete rows, alter owner_id, or disable RLS.
begin;

do $$
declare
  required_policy_count integer;
  display_rpc_is_safe boolean;
begin
  -- Fail closed if the tenant-scoped policies from user_approval_setup.sql are absent.
  select count(distinct policyname)
    into required_policy_count
  from pg_policies
  where schemaname='public'
    and (
      (tablename='participants' and policyname in (
        'tenant participants select','tenant participants insert',
        'tenant participants update','tenant participants delete'))
      or
      (tablename='gifts' and policyname in (
        'tenant gifts select','tenant gifts insert',
        'tenant gifts update','tenant gifts delete'))
      or
      (tablename='spins' and policyname in (
        'tenant spins select','tenant spins insert',
        'tenant spins update','tenant spins delete'))
    );

  if required_policy_count <> 12 then
    raise exception 'MAXIM hardening stopped: expected all 12 tenant policies from user_approval_setup.sql, found %. Run the read-only audit and reconcile migration history first.', required_policy_count;
  end if;

  if to_regclass('public.display_shares') is null
     or to_regprocedure('public.maxim_get_display_data(text)') is null then
    raise exception 'MAXIM hardening stopped: display_shares or maxim_get_display_data(text) is missing. Do not remove LIVE policies until token RPC is installed.';
  end if;

  select coalesce(bool_and(p.prosecdef),false)
    into display_rpc_is_safe
  from pg_proc p
  where p.oid=to_regprocedure('public.maxim_get_display_data(text)');

  if not display_rpc_is_safe
     or not has_function_privilege('anon','public.maxim_get_display_data(text)','EXECUTE') then
    raise exception 'MAXIM hardening stopped: LIVE token RPC must be SECURITY DEFINER and executable by anon before legacy read policies are removed.';
  end if;

  if not exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='participants' and column_name='owner_id'
  ) or not exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='gifts' and column_name='owner_id'
  ) or not exists (
    select 1 from information_schema.columns
    where table_schema='public' and table_name='spins' and column_name='owner_id'
  ) then
    raise exception 'MAXIM hardening stopped: owner_id is missing from one or more tenant tables.';
  end if;
end;
$$;

-- Remove legacy permissive policies that bypass owner-scoped policies.
drop policy if exists live_read_participants on public.participants;
drop policy if exists live_read_gifts on public.gifts;
drop policy if exists live_read_spins on public.spins;
drop policy if exists admins_manage_participants on public.participants;
drop policy if exists admins_manage_gifts on public.gifts;
drop policy if exists admins_manage_spins on public.spins;

commit;
