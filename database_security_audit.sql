-- MAXIM SPIN PRO: READ-ONLY production security audit
-- Run in Supabase SQL Editor. This script does not modify schema, policies, grants, or data.
with target_tables as (
  select unnest(array[
    'participants','gifts','spins','app_settings','admin_app_settings',
    'user_app_settings','user_approvals','display_shares','user_roles'
  ]) as table_name
),
rls as (
  select c.relname as table_name, c.relrowsecurity, c.relforcerowsecurity
  from pg_class c
  join pg_namespace n on n.oid=c.relnamespace
  where n.nspname='public' and c.relkind='r'
),
policy_rows as (
  select schemaname, tablename, policyname, roles, cmd, qual, with_check
  from pg_policies
  where schemaname='public'
    and tablename in (select table_name from target_tables)
),
owner_cols as (
  select table_schema, table_name, column_name, data_type, is_nullable
  from information_schema.columns
  where table_schema in ('public','private')
    and table_name in ('participants','gifts','spins','user_roles')
    and column_name in ('owner_id','user_id','role','is_active')
),
role_tables as (
  select n.nspname as schema_name, c.relname as table_name,
         string_agg(a.attname, ', ' order by a.attnum) as columns
  from pg_class c
  join pg_namespace n on n.oid=c.relnamespace
  join pg_attribute a on a.attrelid=c.oid and a.attnum>0 and not a.attisdropped
  where c.relkind='r' and n.nspname in ('public','private') and c.relname='user_roles'
  group by n.nspname,c.relname
),
grant_rows as (
  select t.table_name,
    has_table_privilege('anon', format('public.%I',t.table_name), 'SELECT') as anon_select,
    has_table_privilege('authenticated', format('public.%I',t.table_name), 'SELECT') as authenticated_select,
    has_table_privilege('authenticated', format('public.%I',t.table_name), 'INSERT') as authenticated_insert,
    has_table_privilege('authenticated', format('public.%I',t.table_name), 'UPDATE') as authenticated_update,
    has_table_privilege('authenticated', format('public.%I',t.table_name), 'DELETE') as authenticated_delete
  from target_tables t
  where to_regclass(format('public.%I',t.table_name)) is not null
),
function_rows as (
  select n.nspname as schema_name, p.proname,
         pg_get_function_identity_arguments(p.oid) as arguments,
         p.prosecdef as security_definer,
         has_function_privilege('anon',p.oid,'EXECUTE') as anon_execute,
         has_function_privilege('authenticated',p.oid,'EXECUTE') as authenticated_execute
  from pg_proc p join pg_namespace n on n.oid=p.pronamespace
  where (n.nspname='public' and p.proname in
      ('maxim_get_display_data','maxim_create_display_share','maxim_revoke_display_share','maxim_record_gift','maxim_complete_mode3_spin','is_admin','is_super_admin','maxim_is_approved'))
     or (n.nspname='private' and p.proname in ('is_admin','is_super_admin','current_user_role'))
)
select 'RLS' as section, r.table_name as object_name,
       format('enabled=%s; forced=%s',r.relrowsecurity,r.relforcerowsecurity) as details
from rls r
union all
select 'POLICY', p.tablename, format('%s | roles=%s | command=%s | USING=%s | CHECK=%s',
       p.policyname,p.roles,p.cmd,coalesce(p.qual,'<none>'),coalesce(p.with_check,'<none>'))
from policy_rows p
union all
select 'COLUMN', c.table_schema||'.'||c.table_name,
       format('%s %s nullable=%s',c.column_name,c.data_type,c.is_nullable)
from owner_cols c
union all
select 'ROLE TABLE', r.schema_name||'.'||r.table_name, 'columns='||r.columns
from role_tables r
union all
select 'TABLE GRANT', g.table_name,
       format('anon SELECT=%s; authenticated SELECT=%s INSERT=%s UPDATE=%s DELETE=%s',
       g.anon_select,g.authenticated_select,g.authenticated_insert,g.authenticated_update,g.authenticated_delete)
from grant_rows g
union all
select 'FUNCTION', f.schema_name||'.'||f.proname||'('||f.arguments||')',
       format('security_definer=%s; anon_execute=%s; authenticated_execute=%s',
       f.security_definer,f.anon_execute,f.authenticated_execute)
from function_rows f
order by section, object_name, details;
