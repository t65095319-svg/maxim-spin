-- MAXIM SPIN PRO: username signup with owner approval + isolated per-user data
-- Run after supabase_setup.sql and secure_roles_setup.sql.
create extension if not exists pgcrypto;
create table if not exists public.user_approvals (
 user_id uuid primary key references auth.users(id) on delete cascade,
 username text not null unique,
 status text not null default 'pending' check(status in ('pending','approved','rejected','blocked')),
 created_at timestamptz not null default now(), reviewed_at timestamptz, rejection_reason text
);
alter table public.user_approvals enable row level security;
create or replace function public.maxim_register_new_user()
returns trigger language plpgsql security definer set search_path=''
as $$
declare v_username text;
begin
 v_username:=lower(coalesce(new.raw_user_meta_data->>'username',split_part(new.email,'@',1)));
 if v_username is null or length(v_username)<3 or length(v_username)>24 then raise exception 'Invalid MAXIM username'; end if;
 insert into public.user_approvals(user_id,username,status) values(new.id,v_username,'pending') on conflict(user_id) do nothing;
 return new;
end; $$;
drop trigger if exists maxim_auth_user_pending_approval on auth.users;
create trigger maxim_auth_user_pending_approval after insert on auth.users for each row execute function public.maxim_register_new_user();
revoke all on function public.maxim_register_new_user() from public, anon, authenticated;

alter table public.participants add column if not exists owner_id uuid references auth.users(id) default auth.uid();
alter table public.gifts add column if not exists owner_id uuid references auth.users(id) default auth.uid();
alter table public.spins add column if not exists owner_id uuid references auth.users(id) default auth.uid();
-- MODE 3: gift coins accumulate by TikTok ID; every 10 coins = 1 spin.
alter table public.participants add column if not exists coin_balance integer not null default 0 check (coin_balance >= 0);
alter table public.gifts add column if not exists coin_value integer not null default 0 check (coin_value >= 0);

create or replace function public.maxim_record_gift(
 p_sender text,
 p_tiktok_id text,
 p_gift_name text,
 p_quantity integer,
 p_coin_value integer
) returns void
language plpgsql
set search_path = public
as $$
declare
 v_participant_id uuid;
begin
 if auth.uid() is null then raise exception 'Authentication required'; end if;
 if coalesce(trim(p_sender),'')='' or coalesce(trim(p_gift_name),'')='' then
  raise exception 'Sender and gift name are required';
 end if;
 if coalesce(trim(p_tiktok_id),'')='' then raise exception 'TikTok ID is required'; end if;
 if p_quantity is null or p_quantity < 1 or p_coin_value is null or p_coin_value < 1 then
  raise exception 'Quantity and coin value must be positive';
 end if;

 select id into v_participant_id
 from public.participants
 where owner_id=auth.uid() and lower(trim(tiktok_id))=lower(trim(p_tiktok_id))
 order by created_at asc limit 1;

 if v_participant_id is null then
  insert into public.participants(name,tiktok_id,coin_balance)
  values(trim(p_sender),trim(p_tiktok_id),p_coin_value)
  returning id into v_participant_id;
 else
  update public.participants
  set coin_balance=coin_balance+p_coin_value
  where id=v_participant_id and owner_id=auth.uid();
 end if;

 insert into public.gifts(sender,tiktok_id,gift_name,quantity,coin_value)
 values(trim(p_sender),trim(p_tiktok_id),trim(p_gift_name),p_quantity,p_coin_value);
end;
$$;
revoke all on function public.maxim_record_gift(text,text,text,integer,integer) from public;
grant execute on function public.maxim_record_gift(text,text,text,integer,integer) to authenticated;

create index if not exists participants_owner_id_idx on public.participants(owner_id);
create index if not exists gifts_owner_id_idx on public.gifts(owner_id);
create index if not exists spins_owner_id_idx on public.spins(owner_id);

-- Separate per-user settings table; keeps legacy admin app_settings primary key unchanged.
create table if not exists public.user_app_settings(
 owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
 key text not null, value jsonb not null default '{}'::jsonb,
 updated_at timestamptz not null default now(), primary key(owner_id,key)
);
alter table public.user_app_settings enable row level security;

-- Separate ADMIN tenants too: do not share wheel theme/mode settings between admins.
create table if not exists public.admin_app_settings(
 owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
 key text not null, value jsonb not null default '{}'::jsonb,
 updated_at timestamptz not null default now(), primary key(owner_id,key)
);
alter table public.admin_app_settings enable row level security;
do $$ begin
  alter publication supabase_realtime add table public.admin_app_settings;
  alter publication supabase_realtime add table public.user_app_settings;
exception when others then
  if sqlstate <> '42710' then raise; end if;
end $$;

do $$
declare p record;
begin
 for p in select schemaname,tablename,policyname from pg_policies
  where schemaname='public' and tablename in ('participants','gifts','spins','app_settings','user_app_settings','admin_app_settings','user_approvals')
 loop execute format('drop policy if exists %I on %I.%I',p.policyname,p.schemaname,p.tablename); end loop;
end $$;

create or replace function public.maxim_is_approved()
returns boolean language sql stable security definer set search_path=''
as $$ select exists(select 1 from public.user_approvals u where u.user_id=auth.uid() and u.status='approved'); $$;
revoke all on function public.maxim_is_approved() from public;
grant execute on function public.maxim_is_approved() to authenticated;

create policy "approval owner or super admin reads" on public.user_approvals for select to authenticated using(user_id=auth.uid() or private.is_super_admin());
create policy "super admin updates approvals" on public.user_approvals for update to authenticated using(public.is_super_admin()) with check(public.is_super_admin());

create policy "tenant participants select" on public.participants for select to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant participants insert" on public.participants for insert to authenticated with check((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant participants update" on public.participants for update to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin()) with check((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant participants delete" on public.participants for delete to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());

create policy "tenant gifts select" on public.gifts for select to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant gifts insert" on public.gifts for insert to authenticated with check((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant gifts update" on public.gifts for update to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin()) with check((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant gifts delete" on public.gifts for delete to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());

create policy "tenant spins select" on public.spins for select to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant spins insert" on public.spins for insert to authenticated with check((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant spins update" on public.spins for update to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin()) with check((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());
create policy "tenant spins delete" on public.spins for delete to authenticated using((owner_id=auth.uid() and (public.maxim_is_approved() or public.is_admin())) or private.is_super_admin());

-- Preserve old global settings for the SUPER ADMIN tenant before closing the legacy table.
insert into public.admin_app_settings(owner_id,key,value,updated_at)
select r.user_id, a.key, a.value, a.updated_at
from public.app_settings a
cross join (
 select user_id from private.user_roles
 where role='super_admin' and is_active=true
 order by created_at asc limit 1
) r
on conflict(owner_id,key) do update
 set value=excluded.value, updated_at=excluded.updated_at;

-- Legacy global settings are deliberately closed; each tenant uses its own settings table.
revoke all on public.app_settings from anon, authenticated;
create policy "tenant admin settings select" on public.admin_app_settings for select to authenticated using((owner_id=auth.uid() and public.is_admin()) or private.is_super_admin());
create policy "tenant admin settings insert" on public.admin_app_settings for insert to authenticated with check((owner_id=auth.uid() and public.is_admin()) or private.is_super_admin());
create policy "tenant admin settings update" on public.admin_app_settings for update to authenticated using((owner_id=auth.uid() and public.is_admin()) or private.is_super_admin()) with check((owner_id=auth.uid() and public.is_admin()) or private.is_super_admin());
create policy "tenant admin settings delete" on public.admin_app_settings for delete to authenticated using((owner_id=auth.uid() and public.is_admin()) or private.is_super_admin());
create policy "tenant user settings select" on public.user_app_settings for select to authenticated using(owner_id=auth.uid() and public.maxim_is_approved());
create policy "tenant user settings insert" on public.user_app_settings for insert to authenticated with check(owner_id=auth.uid() and public.maxim_is_approved());
create policy "tenant user settings update" on public.user_app_settings for update to authenticated using(owner_id=auth.uid() and public.maxim_is_approved()) with check(owner_id=auth.uid() and public.maxim_is_approved());
create policy "tenant user settings delete" on public.user_app_settings for delete to authenticated using(owner_id=auth.uid() and public.maxim_is_approved());

revoke all on public.user_approvals,public.participants,public.gifts,public.spins,public.app_settings,public.user_app_settings,public.admin_app_settings from anon;
grant select,update on public.user_approvals to authenticated;
grant select,insert,update,delete on public.participants,public.gifts,public.spins,public.user_app_settings,public.admin_app_settings to authenticated;

 
-- MODE 3: atomically spend 10 coins and record the real spin.
-- The balance update and history insert succeed or fail together.
create or replace function public.maxim_complete_mode3_spin(
 p_participant_id uuid,
 p_winner_name text
) returns integer
language plpgsql
set search_path = public
as $$
declare
 v_remaining integer;
begin
 if auth.uid() is null then raise exception 'Authentication required'; end if;
 if coalesce(trim(p_winner_name),'')='' then raise exception 'Winner name is required'; end if;

 update public.participants
 set coin_balance=coin_balance-10
 where id=p_participant_id
   and owner_id=auth.uid()
   and coin_balance>=10
 returning coin_balance into v_remaining;

 if v_remaining is null then
  raise exception 'Participant not found or fewer than 10 coins remain';
 end if;

 insert into public.spins(winner_name,is_prank,owner_id)
 values(trim(p_winner_name),false,auth.uid());

 return v_remaining;
end;
$$;
revoke all on function public.maxim_complete_mode3_spin(uuid,text) from public;
grant execute on function public.maxim_complete_mode3_spin(uuid,text) to authenticated;
