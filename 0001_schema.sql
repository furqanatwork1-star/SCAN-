-- 0001_schema.sql — tables, indexes and the signup trigger.
-- Run order: 0001 → 0002 → 0003 → 0004 → configure_admins.sql
create extension if not exists pgcrypto;

-- ---------------------------------------------------------------- profiles
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  full_name text,
  phone text,
  dob date,
  gender text check (gender in ('male','female','other','prefer_not_to_say')),
  city text,
  country text,
  avatar_url text,
  role text not null default 'user' check (role in ('user','admin')),
  is_blocked boolean not null default false,
  profile_completed boolean not null default false,
  password_set boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists profiles_role_idx on public.profiles(role);
create index if not exists profiles_blocked_idx on public.profiles(is_blocked);
create index if not exists profiles_email_idx on public.profiles(lower(email));

create or replace function public.touch_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end $$;

drop trigger if exists profiles_touch on public.profiles;
create trigger profiles_touch before update on public.profiles
for each row execute function public.touch_updated_at();

-- ------------------------------------------------------------------- scans
create table if not exists public.scans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  type text not null check (type in ('profile','website','message','image')),
  input_summary text not null default '',
  label text not null,
  confidence numeric(5,4) not null default 0 check (confidence >= 0 and confidence <= 1),
  trust_score int not null check (trust_score between 0 and 100),
  risk_percent int not null check (risk_percent between 0 and 100),
  risk_level text not null check (risk_level in ('high','suspicious','safe','uncertain')),
  reasons jsonb not null default '[]'::jsonb,
  details jsonb not null default '{}'::jsonb,
  model_version text not null default '',
  created_at timestamptz not null default now()
);

create index if not exists scans_user_created_idx on public.scans(user_id, created_at desc);
create index if not exists scans_type_idx on public.scans(type);
create index if not exists scans_risk_idx on public.scans(risk_level);
create index if not exists scans_created_idx on public.scans(created_at desc);

-- -------------------------------------------------------------- audit logs
create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  admin_id uuid references public.profiles(id) on delete set null,
  action text not null,
  target_user_id uuid,
  meta jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists audit_logs_created_idx on public.audit_logs(created_at desc);
create index if not exists audit_logs_admin_idx on public.audit_logs(admin_id);

-- ------------------------------------------------------------ admin slots
-- Exactly four rows. Replace the placeholder emails with the real Gmail
-- addresses using scripts/configure_admins.sql.
create table if not exists public.admin_allowlist (
  slot int primary key check (slot between 1 and 4),
  email text not null unique
);

insert into public.admin_allowlist (slot, email) values
  (1, 'admin1@example.com'),
  (2, 'admin2@example.com'),
  (3, 'admin3@example.com'),
  (4, 'admin4@example.com')
on conflict (slot) do nothing;

alter table public.admin_allowlist enable row level security;
-- No policies: only SECURITY DEFINER functions and the service role may touch it.

-- Cap the number of admins at exactly four, forever.
create or replace function public.enforce_admin_limit()
returns trigger language plpgsql as $$
declare
  other_admins int;
begin
  if new.role = 'admin' and (tg_op = 'INSERT' or old.role is distinct from 'admin') then
    select count(*) into other_admins
      from public.profiles
     where role = 'admin' and id <> new.id;
    if other_admins >= 4 then
      raise exception 'ADMIN_LIMIT_REACHED: exactly four admins are allowed';
    end if;
  end if;
  return new;
end $$;

drop trigger if exists profiles_admin_limit on public.profiles;
create trigger profiles_admin_limit before insert or update of role on public.profiles
for each row execute function public.enforce_admin_limit();

-- Users may never change their own role / blocked flag / email.
create or replace function public.protect_profile_columns()
returns trigger language plpgsql as $$
begin
  if auth.uid() is not null and auth.uid() = old.id then
    if new.role is distinct from old.role
       or new.is_blocked is distinct from old.is_blocked
       or new.email is distinct from old.email then
      raise exception 'PROTECTED_COLUMNS: role, is_blocked and email are server-managed';
    end if;
  end if;
  return new;
end $$;

drop trigger if exists profiles_protect on public.profiles;
create trigger profiles_protect before update on public.profiles
for each row execute function public.protect_profile_columns();

-- --------------------------------------------------------- signup trigger
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  assigned_role text := 'user';
begin
  if exists (
    select 1 from public.admin_allowlist a
     where lower(a.email) = lower(coalesce(new.email, ''))
  ) then
    assigned_role := 'admin';
  end if;

  insert into public.profiles (
    id, email, full_name, avatar_url, role
  ) values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'full_name', new.raw_user_meta_data->>'name'),
    new.raw_user_meta_data->>'avatar_url',
    assigned_role
  )
  on conflict (id) do update
    set email = excluded.email,
        full_name = coalesce(public.profiles.full_name, excluded.full_name),
        avatar_url = coalesce(public.profiles.avatar_url, excluded.avatar_url);

  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute function public.handle_new_user();
