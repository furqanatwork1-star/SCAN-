-- 0003_admin.sql — server-side admin API. Every function verifies the caller
-- is an unblocked admin. There is no "promote" function anywhere.
create or replace function public.admin_list_users(
  p_search text default '',
  p_role text default null,
  p_blocked boolean default null,
  p_limit int default 50,
  p_offset int default 0
)
returns table (
  id uuid, email text, full_name text, role text, is_blocked boolean,
  profile_completed boolean, city text, country text, created_at timestamptz,
  scan_count bigint, last_scan_at timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  return query
  select p.id, p.email, p.full_name, p.role, p.is_blocked,
         p.profile_completed, p.city, p.country, p.created_at,
         count(s.id) as scan_count, max(s.created_at) as last_scan_at
    from public.profiles p
    left join public.scans s on s.user_id = p.id
   where (coalesce(p_search, '') = ''
          or p.email ilike '%' || p_search || '%'
          or p.full_name ilike '%' || p_search || '%')
     and (p_role is null or p.role = p_role)
     and (p_blocked is null or p.is_blocked = p_blocked)
   group by p.id
   order by p.created_at desc
   limit least(greatest(p_limit, 1), 200)
  offset greatest(p_offset, 0);
end $$;

create or replace function public.admin_user_detail(p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  result jsonb;
begin
  if not public.is_admin() then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  select jsonb_build_object(
    'profile', to_jsonb(p) - 'role' || jsonb_build_object('role', p.role),
    'scans', coalesce((
      select jsonb_agg(to_jsonb(s) order by s.created_at desc)
      from (
        select * from public.scans where user_id = p_user_id
        order by created_at desc limit 100
      ) s
    ), '[]'::jsonb),
    'scan_count', (select count(*) from public.scans where user_id = p_user_id)
  )
  into result
  from public.profiles p
  where p.id = p_user_id;

  if result is null then
    raise exception 'USER_NOT_FOUND' using errcode = 'P0002';
  end if;
  return result;
end $$;

create or replace function public.admin_set_blocked(p_user_id uuid, p_blocked boolean)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.profiles%rowtype;
begin
  if not public.is_admin() then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  select * into target from public.profiles where id = p_user_id;
  if not found then
    raise exception 'USER_NOT_FOUND' using errcode = 'P0002';
  end if;
  if target.role = 'admin' then
    raise exception 'ADMIN_IMMUTABLE: admins cannot block or unblock other admins'
      using errcode = '42501';
  end if;

  update public.profiles set is_blocked = p_blocked where id = p_user_id;
  insert into public.audit_logs (admin_id, action, target_user_id, meta)
  values (auth.uid(), case when p_blocked then 'block_user' else 'unblock_user' end,
          p_user_id, jsonb_build_object('email', target.email));
end $$;

create or replace function public.admin_reset_access(p_user_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.profiles%rowtype;
begin
  if not public.is_admin() then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  select * into target from public.profiles where id = p_user_id;
  if not found then
    raise exception 'USER_NOT_FOUND' using errcode = 'P0002';
  end if;
  if target.role = 'admin' and p_user_id <> auth.uid() then
    raise exception 'ADMIN_IMMUTABLE: admins cannot reset another admin'
      using errcode = '42501';
  end if;

  delete from auth.sessions where user_id = p_user_id;
  delete from auth.refresh_tokens where user_id = p_user_id::text;
  update public.profiles set password_set = false where id = p_user_id;

  insert into public.audit_logs (admin_id, action, target_user_id, meta)
  values (auth.uid(), 'reset_access', p_user_id, jsonb_build_object('email', target.email));
end $$;

create or replace function public.admin_delete_user(p_user_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.profiles%rowtype;
begin
  if not public.is_admin() then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  select * into target from public.profiles where id = p_user_id;
  if not found then
    raise exception 'USER_NOT_FOUND' using errcode = 'P0002';
  end if;
  if target.role = 'admin' then
    raise exception 'ADMIN_IMMUTABLE: admins cannot delete admins'
      using errcode = '42501';
  end if;

  insert into public.audit_logs (admin_id, action, target_user_id, meta)
  values (auth.uid(), 'delete_user', p_user_id,
          jsonb_build_object('email', target.email, 'full_name', target.full_name));

  -- profiles/scans cascade from auth.users
  delete from auth.users where id = p_user_id;
end $$;

create or replace function public.admin_stats()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  return jsonb_build_object(
    'users_total', (select count(*) from public.profiles),
    'users_blocked', (select count(*) from public.profiles where is_blocked),
    'admins_total', (select count(*) from public.profiles where role = 'admin'),
    'scans_total', (select count(*) from public.scans),
    'by_type', coalesce((
      select jsonb_object_agg(type, c) from (
        select type, count(*) c from public.scans group by type
      ) t), '{}'::jsonb),
    'by_risk', coalesce((
      select jsonb_object_agg(risk_level, c) from (
        select risk_level, count(*) c from public.scans group by risk_level
      ) t), '{}'::jsonb),
    'fraud_rate_percent', coalesce((
      select round(100.0 * count(*) filter (where risk_level = 'high')
             / greatest(count(*), 1), 1) from public.scans), 0),
    'daily', coalesce((
      select jsonb_agg(jsonb_build_object('day', d, 'count', c) order by d) from (
        select date_trunc('day', created_at)::date d, count(*) c
        from public.scans
        where created_at > now() - interval '14 days'
        group by 1
      ) t), '[]'::jsonb),
    'per_model', coalesce((
      select jsonb_agg(jsonb_build_object(
        'type', type, 'count', c, 'high_risk', high_c,
        'fraud_rate_percent', round(100.0 * high_c / greatest(c, 1), 1)
      ) order by c desc) from (
        select type, count(*) c,
               count(*) filter (where risk_level = 'high') high_c
        from public.scans group by type
      ) t), '[]'::jsonb)
  );
end $$;

create or replace function public.admin_scans(
  p_type text default null,
  p_risk text default null,
  p_limit int default 100,
  p_offset int default 0
)
returns setof public.scans
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  return query
  select s.* from public.scans s
   where (p_type is null or s.type = p_type)
     and (p_risk is null or s.risk_level = p_risk)
   order by s.created_at desc
   limit least(greatest(p_limit, 1), 500)
  offset greatest(p_offset, 0);
end $$;

create or replace function public.admin_audit(p_limit int default 100, p_offset int default 0)
returns setof public.audit_logs
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'FORBIDDEN' using errcode = '42501';
  end if;

  return query
  select a.* from public.audit_logs a
   order by a.created_at desc
   limit least(greatest(p_limit, 1), 500)
  offset greatest(p_offset, 0);
end $$;

-- Setup-only: set the four allowed admin emails atomically and sync roles.
create or replace function public.set_admin_allowlist(
  e1 text, e2 text, e3 text, e4 text
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if e1 is null or e2 is null or e3 is null or e4 is null
     or e1 = '' or e2 = '' or e3 = '' or e4 = '' then
    raise exception 'All four admin emails are required';
  end if;
  if lower(e1) = lower(e2) or lower(e1) = lower(e3) or lower(e1) = lower(e4)
     or lower(e2) = lower(e3) or lower(e2) = lower(e4)
     or lower(e3) = lower(e4) then
    raise exception 'Admin emails must be distinct';
  end if;

  delete from public.admin_allowlist;
  insert into public.admin_allowlist (slot, email) values
    (1, lower(e1)), (2, lower(e2)), (3, lower(e3)), (4, lower(e4));

  -- Promote allowlisted accounts, demote anyone else.
  update public.profiles p
     set role = case
       when exists (select 1 from public.admin_allowlist a where lower(a.email) = lower(p.email))
       then 'admin' else 'user' end;
end $$;

revoke all on function public.admin_list_users(text, text, boolean, int, int) from public, anon;
revoke all on function public.admin_user_detail(uuid) from public, anon;
revoke all on function public.admin_set_blocked(uuid, boolean) from public, anon;
revoke all on function public.admin_reset_access(uuid) from public, anon;
revoke all on function public.admin_delete_user(uuid) from public, anon;
revoke all on function public.admin_stats() from public, anon;
revoke all on function public.admin_scans(text, text, int, int) from public, anon;
revoke all on function public.admin_audit(int, int) from public, anon;
revoke all on function public.set_admin_allowlist(text, text, text, text) from public, anon, authenticated;

grant execute on function public.admin_list_users(text, text, boolean, int, int) to authenticated;
grant execute on function public.admin_user_detail(uuid) to authenticated;
grant execute on function public.admin_set_blocked(uuid, boolean) to authenticated;
grant execute on function public.admin_reset_access(uuid) to authenticated;
grant execute on function public.admin_delete_user(uuid) to authenticated;
grant execute on function public.admin_stats() to authenticated;
grant execute on function public.admin_scans(text, text, int, int) to authenticated;
grant execute on function public.admin_audit(int, int) to authenticated;
grant execute on function public.set_admin_allowlist(text, text, text, text) to service_role;
