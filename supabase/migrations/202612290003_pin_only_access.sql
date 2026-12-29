create table if not exists public.ncl_pin_settings (
  id integer primary key check (id = 1),
  pin_hash text not null check (length(pin_hash) = 64),
  updated_at timestamptz not null default now()
);

insert into public.ncl_pin_settings (id, pin_hash)
values (1, 'ed946f65d2c785d90e827c5ffd879ce3b49c68d4c88013074176a7e73bc58bcf')
on conflict (id) do nothing;

create table if not exists public.ncl_pin_sessions (
  token_hash text primary key check (length(token_hash) = 64),
  device_id text not null check (length(device_id) between 12 and 80),
  device_label text not null check (length(btrim(device_label)) between 1 and 60),
  created_at timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  expires_at timestamptz not null
);

create index if not exists ncl_pin_sessions_last_seen_idx
on public.ncl_pin_sessions (last_seen desc);

create table if not exists public.ncl_pin_login_attempts (
  client_key text primary key check (length(client_key) = 64),
  failures integer not null default 0 check (failures >= 0),
  window_started_at timestamptz not null default now(),
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);

alter table public.ncl_pin_settings enable row level security;
alter table public.ncl_pin_sessions enable row level security;
alter table public.ncl_pin_login_attempts enable row level security;
revoke all on public.ncl_pin_settings, public.ncl_pin_sessions, public.ncl_pin_login_attempts from public, anon, authenticated;
grant all on public.ncl_pin_settings, public.ncl_pin_sessions, public.ncl_pin_login_attempts to service_role;

create or replace function public.ncl_pin_is_locked(p_client_key text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(
    (select locked_until > pg_catalog.now()
     from public.ncl_pin_login_attempts
     where client_key = p_client_key),
    false
  );
$$;

create or replace function public.ncl_pin_record_failure(p_client_key text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  is_locked boolean;
begin
  if length(p_client_key) <> 64 then
    raise exception 'Invalid client key';
  end if;

  insert into public.ncl_pin_login_attempts as attempt (
    client_key, failures, window_started_at, locked_until, updated_at
  )
  values (p_client_key, 1, pg_catalog.now(), null, pg_catalog.now())
  on conflict (client_key) do update
  set failures = case
        when attempt.window_started_at <= pg_catalog.now() - interval '15 minutes' then 1
        else attempt.failures + 1
      end,
      window_started_at = case
        when attempt.window_started_at <= pg_catalog.now() - interval '15 minutes' then pg_catalog.now()
        else attempt.window_started_at
      end,
      locked_until = case
        when attempt.window_started_at <= pg_catalog.now() - interval '15 minutes' then null
        when attempt.failures + 1 >= 5 then pg_catalog.now() + interval '15 minutes'
        else attempt.locked_until
      end,
      updated_at = pg_catalog.now()
  returning locked_until > pg_catalog.now() into is_locked;

  return coalesce(is_locked, false);
end;
$$;

create or replace function public.ncl_pin_clear_attempts(p_client_key text)
returns void
language sql
security definer
set search_path = ''
as $$
  delete from public.ncl_pin_login_attempts where client_key = p_client_key;
$$;

revoke all on function public.ncl_pin_is_locked(text) from public, anon, authenticated;
revoke all on function public.ncl_pin_record_failure(text) from public, anon, authenticated;
revoke all on function public.ncl_pin_clear_attempts(text) from public, anon, authenticated;
grant execute on function public.ncl_pin_is_locked(text) to service_role;
grant execute on function public.ncl_pin_record_failure(text) to service_role;
grant execute on function public.ncl_pin_clear_attempts(text) to service_role;
