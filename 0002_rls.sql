-- 0002_rls.sql — row level security and column-level grants.
alter table public.profiles enable row level security;
alter table public.scans enable row level security;
alter table public.audit_logs enable row level security;

-- Helper runs as definer so it can read profiles inside policies without
-- recursion. A blocked admin loses admin powers immediately.
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
     where id = auth.uid() and role = 'admin' and is_blocked = false
  );
$$;

revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- ---------------------------------------------------------------- profiles
drop policy if exists profiles_select_own on public.profiles;
create policy profiles_select_own on public.profiles
  for select to authenticated
  using (auth.uid() = id or public.is_admin());

drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own on public.profiles
  for update to authenticated
  using (auth.uid() = id)
  with check (auth.uid() = id);

drop policy if exists profiles_admin_read on public.profiles;
create policy profiles_admin_read on public.profiles
  for select to authenticated
  using (public.is_admin());

-- No INSERT/DELETE policies for clients: rows are created by the signup
-- trigger and deleted by admins through SECURITY DEFINER functions.

-- ------------------------------------------------------------------- scans
drop policy if exists scans_select_own on public.scans;
create policy scans_select_own on public.scans
  for select to authenticated
  using (user_id = auth.uid() or public.is_admin());

drop policy if exists scans_insert_own on public.scans;
create policy scans_insert_own on public.scans
  for insert to authenticated
  with check (user_id = auth.uid());

-- No UPDATE/DELETE: reports are immutable for users and admins.

-- -------------------------------------------------------------- audit logs
drop policy if exists audit_select_admin on public.audit_logs;
create policy audit_select_admin on public.audit_logs
  for select to authenticated
  using (public.is_admin());

-- ------------------------------------------------- column-level privileges
revoke all on table public.profiles from anon, authenticated;
grant select on table public.profiles to authenticated;
grant update (full_name, phone, dob, gender, city, country, avatar_url,
              profile_completed, password_set)
  on table public.profiles to authenticated;

revoke all on table public.scans from anon, authenticated;
grant select, insert on table public.scans to authenticated;

revoke all on table public.audit_logs from anon, authenticated;
grant select on table public.audit_logs to authenticated;

revoke all on table public.admin_allowlist from anon, authenticated;
