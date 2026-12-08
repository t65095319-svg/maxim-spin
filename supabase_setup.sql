-- MAXIM SPIN PRO: chạy toàn bộ SQL này trong Supabase > SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.participants (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  tiktok_id text default '',
  avatar_url text,
  created_at timestamptz not null default now()
);
create table if not exists public.gifts (
  id uuid primary key default gen_random_uuid(),
  sender text not null,
  tiktok_id text default '',
  gift_name text not null,
  quantity integer not null default 1 check (quantity > 0),
  created_at timestamptz not null default now()
);
create table if not exists public.spins (
  id uuid primary key default gen_random_uuid(),
  winner_name text not null,
  created_at timestamptz not null default now()
);
alter table public.spins add column if not exists is_prank boolean not null default false;

alter table public.participants enable row level security;
alter table public.gifts enable row level security;
alter table public.spins enable row level security;

drop policy if exists "public read participants" on public.participants;
create policy "public read participants" on public.participants for select to anon, authenticated using (true);
drop policy if exists "admin manage participants" on public.participants;
create policy "admin manage participants" on public.participants for all to authenticated using (true) with check (true);

drop policy if exists "public read gifts" on public.gifts;
create policy "public read gifts" on public.gifts for select to anon, authenticated using (true);
drop policy if exists "admin insert gifts" on public.gifts;
create policy "admin insert gifts" on public.gifts for insert to authenticated with check (true);

drop policy if exists "public read spins" on public.spins;
create policy "public read spins" on public.spins for select to anon, authenticated using (true);
drop policy if exists "admin insert spins" on public.spins;
create policy "admin insert spins" on public.spins for insert to authenticated with check (true);

-- Cho phép realtime gửi thay đổi tới màn hình LIVE.
do $$ begin
  alter publication supabase_realtime add table public.participants;
exception when duplicate_object then null; when others then
  if sqlstate <> '42710' then raise; end if;
end $$;
do $$ begin
  alter publication supabase_realtime add table public.gifts;
exception when others then
  if sqlstate <> '42710' then raise; end if;
end $$;
do $$ begin
  alter publication supabase_realtime add table public.spins;
exception when others then
  if sqlstate <> '42710' then raise; end if;
end $$;


create table if not exists public.app_settings (
  key text primary key,
  value jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
alter table public.app_settings enable row level security;
drop policy if exists "public read app settings" on public.app_settings;
create policy "public read app settings" on public.app_settings for select to anon, authenticated using (true);
drop policy if exists "admin manage app settings" on public.app_settings;
create policy "admin manage app settings" on public.app_settings for all to authenticated using (true) with check (true);
do $$ begin
  alter publication supabase_realtime add table public.app_settings;
exception when others then
  if sqlstate <> '42710' then raise; end if;
end $$;
