-- MAXIM SPIN PRO: private, tenant-scoped LIVE DISPLAY share tokens
-- Run AFTER supabase_setup.sql, secure_roles_setup.sql and user_approval_setup.sql.
create table if not exists public.display_shares (
  owner_id uuid primary key references auth.users(id) on delete cascade,
  token_hash text not null unique,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);
alter table public.display_shares enable row level security;
revoke all on public.display_shares from public, anon, authenticated;

create or replace function public.maxim_create_display_share()
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare v_token text;
begin
  if auth.uid() is null or not public.is_admin() then
    raise exception 'ADMIN access required';
  end if;
  v_token := replace(pg_catalog.gen_random_uuid()::text,'-','') || replace(pg_catalog.gen_random_uuid()::text,'-','') || replace(pg_catalog.gen_random_uuid()::text,'-','') || replace(pg_catalog.gen_random_uuid()::text,'-','');
  insert into public.display_shares(owner_id, token_hash, is_active, created_at, revoked_at)
  values(auth.uid(), encode(public.digest(convert_to(v_token, 'UTF8'), 'sha256'), 'hex'), true, now(), null)
  on conflict(owner_id) do update
    set token_hash=excluded.token_hash, is_active=true, created_at=now(), revoked_at=null;
  return v_token;
end;
$$;

create or replace function public.maxim_revoke_display_share()
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null or not public.is_admin() then
    raise exception 'ADMIN access required';
  end if;
  update public.display_shares set is_active=false, revoked_at=now()
   where owner_id=auth.uid();
  return found;
end;
$$;

create or replace function public.maxim_get_display_data(p_token text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare v_owner uuid; v_result jsonb;
begin
  if p_token is null or length(p_token) < 32 or length(p_token) > 128 then
    return jsonb_build_object('valid',false,'reason','invalid_token');
  end if;
  select owner_id into v_owner
    from public.display_shares
   where token_hash=encode(public.digest(convert_to(p_token, 'UTF8'), 'sha256'), 'hex')
     and is_active=true;
  if v_owner is null then
    return jsonb_build_object('valid',false,'reason','revoked_or_invalid');
  end if;
  select jsonb_build_object(
    'valid',true,
    'participants',coalesce((select jsonb_agg(jsonb_build_object(
      'id',p.id,'name',p.name,'avatar_url',p.avatar_url,'coin_balance',p.coin_balance
    ) order by p.created_at asc) from public.participants p where p.owner_id=v_owner),'[]'::jsonb),
    'spins',coalesce((
      select jsonb_agg(jsonb_build_object(
        'winner_name',recent.winner_name,'is_prank',recent.is_prank,'created_at',recent.created_at
      ) order by recent.created_at desc)
      from (
        select s.winner_name,s.is_prank,s.created_at
        from public.spins s
        where s.owner_id=v_owner
        order by s.created_at desc
        limit 100
      ) recent
    ),'[]'::jsonb),
    'theme',coalesce((select a.value from public.admin_app_settings a where a.owner_id=v_owner and a.key='wheel_theme' limit 1),'{}'::jsonb),
    'spin_mode',coalesce((select a.value->>'mode' from public.admin_app_settings a where a.owner_id=v_owner and a.key='spin_mode' limit 1),'mode1')
  ) into v_result;
  return v_result;
end;
$$;

revoke all on function public.maxim_create_display_share() from public, anon;
revoke all on function public.maxim_revoke_display_share() from public, anon;
revoke all on function public.maxim_get_display_data(text) from public;
grant execute on function public.maxim_create_display_share() to authenticated;
grant execute on function public.maxim_revoke_display_share() to authenticated;
grant execute on function public.maxim_get_display_data(text) to anon, authenticated;
