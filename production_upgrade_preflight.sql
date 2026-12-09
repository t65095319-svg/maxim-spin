-- MAXIM SPIN PRO: READ-ONLY production upgrade preflight
-- Run only after database_security_audit.sql. This script performs SELECTs only.
-- It reveals migration drift; it does NOT change roles, policies, grants, schema, or rows.

with target_tables(table_name) as (
  values
    ('participants'),('gifts'),('spins'),('app_settings'),
    ('admin_app_settings'),('user_app_settings'),('user_approvals'),
    ('display_shares'),('access_keys'),('access_key_devices'),('user_roles')
),
table_state as (
  select t.table_name,
         to_regclass(format('public.%I',t.table_name)) is not null as exists_public,
         c.relrowsecurity as rls_enabled,
         c.relforcerowsecurity as rls_forced,
         coalesce(s.n_live_tup,0) as estimated_rows
  from target_tables t
  left join pg_class c on c.oid=to_regclass(format('public.%I',t.table_name))
  left join pg_stat_user_tables s on s.relid=c.oid
),
owner_columns as (
  select table_schema,table_name,column_name,data_type,is_nullable,column_default
  from information_schema.columns
  where table_schema in ('public','private')
    and table_name in ('participants','gifts','spins','user_roles')
    and column_name in ('owner_id','user_id','role','is_active')
),
policies as (
  select schemaname,tablename,policyname,roles,cmd,qual,with_check
  from pg_policies
  where schemaname='public'
    and tablename in (select table_name from target_tables)
),
grants as (
  select t.table_name,
    has_table_privilege('anon',format('public.%I',t.table_name),'SELECT') as anon_select,
    has_table_privilege('authenticated',format('public.%I',t.table_name),'SELECT') as auth_select,
    has_table_privilege('authenticated',format('public.%I',t.table_name),'INSERT') as auth_insert,
    has_table_privilege('authenticated',format('public.%I',t.table_name),'UPDATE') as auth_update,
    has_table_privilege('authenticated',format('public.%I',t.table_name),'DELETE') as auth_delete
  from target_tables t
  where to_regclass(format('public.%I',t.table_name)) is not null
),
functions as (
  select n.nspname as schema_name,p.proname,
    pg_get_function_identity_arguments(p.oid) as arguments,
    p.prosecdef as security_definer,
    p.proconfig as function_settings,
    has_function_privilege('anon',p.oid,'EXECUTE') as anon_execute,
    has_function_privilege('authenticated',p.oid,'EXECUTE') as auth_execute,
    pg_get_functiondef(p.oid) as definition
  from pg_proc p
  join pg_namespace n on n.oid=p.pronamespace
  where (n.nspname='private' and p.proname in ('current_user_role','is_admin','is_super_admin'))
     or (n.nspname='public' and p.proname in (
       'is_admin','is_super_admin','maxim_is_approved',
       'maxim_get_display_data','maxim_create_display_share',
       'maxim_revoke_display_share','maxim_record_gift',
       'maxim_complete_mode3_spin','validate_access_key'
     ))
)
select 'TABLE',table_name,
  format('exists_public=%s; rls_enabled=%s; rls_forced=%s; estimated_rows=%s',
    exists_public,coalesce(rls_enabled,false),coalesce(rls_forced,false),estimated_rows) as details
from table_state
union all
select 'COLUMN',table_schema||'.'||table_name,
  format('%s %s nullable=%s default=%s',column_name,data_type,is_nullable,coalesce(column_default,'<none>'))
from owner_columns
union all
select 'POLICY',tablename,
  format('%s | roles=%s | command=%s | USING=%s | CHECK=%s',
    policyname,roles,cmd,coalesce(qual,'<none>'),coalesce(with_check,'<none>'))
from policies
union all
select 'TABLE GRANT',table_name,
  format('anon SELECT=%s; authenticated SELECT=%s INSERT=%s UPDATE=%s DELETE=%s',
    anon_select,auth_select,auth_insert,auth_update,auth_delete)
from grants
union all
select 'FUNCTION META',schema_name||'.'||proname||'('||arguments||')',
  format('security_definer=%s; anon_execute=%s; authenticated_execute=%s; settings=%s',
    security_definer,anon_execute,auth_execute,coalesce(function_settings::text,'<none>'))
from functions
union all
select 'FUNCTION DEFINITION',schema_name||'.'||proname||'('||arguments||')',definition
from functions
union all
select 'ROLE REGISTRY',n.nspname||'.'||c.relname,
  'table exists; inspect COLUMN rows above for exact schema'
from pg_class c
join pg_namespace n on n.oid=c.relnamespace
where c.relkind in ('r','p') and c.relname='user_roles'
  and n.nspname in ('public','private')
order by 1,2,3;
