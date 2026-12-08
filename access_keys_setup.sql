-- MAXIM SPIN PRO: owner-managed access keys and device limits
-- Run this migration in Supabase SQL Editor AFTER the secure setup V2.
create extension if not exists pgcrypto;

create table if not exists public.access_keys (
  id uuid primary key default gen_random_uuid(),
  label text not null default 'Người dùng',
  key_hash text not null unique,
  is_active boolean not null default true,
  max_devices integer not null default 1 check (max_devices between 1 and 20),
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);

create table if not exists public.access_key_devices (
  id uuid primary key default gen_random_uuid(),
  key_id uuid not null references public.access_keys(id) on delete cascade,
  device_hash text not null,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  unique(key_id, device_hash)
);

alter table public.access_keys enable row level security;
alter table public.access_key_devices enable row level security;

-- Remove any older permissive policies before installing the owner-only policies.
do $$
declare p record;
begin
 for p in select schemaname,tablename,policyname from pg_policies
  where schemaname='public' and tablename in ('access_keys','access_key_devices')
 loop execute format('drop policy if exists %I on %I.%I',p.policyname,p.schemaname,p.tablename); end loop;
end $$;

revoke all on public.access_keys, public.access_key_devices from anon;
grant select, insert, update, delete on public.access_keys, public.access_key_devices to authenticated;

drop policy if exists "owner manages access keys" on public.access_keys;
create policy "owner manages access keys" on public.access_keys
  for all to authenticated
  using (private.is_super_admin())
  with check (private.is_super_admin());

drop policy if exists "owner manages key devices" on public.access_key_devices;
create policy "owner manages key devices" on public.access_key_devices
  for all to authenticated
  using (private.is_super_admin())
  with check (private.is_super_admin());

create or replace function public.validate_access_key(p_key text, p_device_hash text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_key public.access_keys%rowtype;
  v_devices integer;
begin
  if p_key is null or length(p_key) < 12 or length(p_key) > 160
     or p_device_hash is null or length(p_device_hash) < 24 or length(p_device_hash) > 128 then
    return jsonb_build_object('valid', false, 'reason', 'invalid_input');
  end if;

  select * into v_key
  from public.access_keys
  where key_hash = encode(public.digest(convert_to(p_key, 'UTF8'), 'sha256'), 'hex')
  for update;

  if not found then
    return jsonb_build_object('valid', false, 'reason', 'invalid_key');
  end if;
  if not v_key.is_active or v_key.revoked_at is not null then
    return jsonb_build_object('valid', false, 'reason', 'revoked');
  end if;
  if v_key.expires_at is not null and v_key.expires_at <= now() then
    return jsonb_build_object('valid', false, 'reason', 'expired');
  end if;

  if exists (
    select 1 from public.access_key_devices d
    where d.key_id = v_key.id and d.device_hash = p_device_hash
  ) then
    update public.access_key_devices
       set last_seen = now()
     where key_id = v_key.id and device_hash = p_device_hash;
  else
    select count(*) into v_devices
      from public.access_key_devices d
     where d.key_id = v_key.id;
    if v_devices >= v_key.max_devices then
      return jsonb_build_object('valid', false, 'reason', 'device_limit');
    end if;
    insert into public.access_key_devices(key_id, device_hash)
    values (v_key.id, p_device_hash);
  end if;

  return jsonb_build_object(
    'valid', true,
    'label', v_key.label,
    'expires_at', v_key.expires_at,
    'key_id', v_key.id
  );
end;
$$;

revoke all on function public.validate_access_key(text, text) from public;
grant execute on function public.validate_access_key(text, text) to anon, authenticated;

-- The key itself is never stored in plaintext. Only its SHA-256 hash is kept.
