-- MAXIM SPIN PRO hardening patch
-- Safe to run repeatedly. Stops before changing anything if multiple active owners exist.
do $$
declare active_owners integer;
begin
  select count(*) into active_owners
  from private.user_roles
  where role = 'super_admin' and is_active = true;

  if active_owners > 1 then
    raise exception 'MAXIM hardening stopped: % active SUPER ADMIN accounts exist. Review private.user_roles before continuing.', active_owners;
  end if;
end;
$$;

-- Enforce the one-active-owner rule in the database, not only in the interface.
create unique index if not exists maxim_one_active_super_admin
  on private.user_roles ((role))
  where role = 'super_admin' and is_active = true;

-- Helpful lookup indexes for common owner-scoped reads.
create index if not exists user_approvals_status_created_idx
  on public.user_approvals (status, created_at);
create index if not exists spins_owner_created_idx
  on public.spins (owner_id, created_at desc);
create index if not exists gifts_owner_created_idx
  on public.gifts (owner_id, created_at desc);
create index if not exists participants_owner_created_idx
  on public.participants (owner_id, created_at);
