create table if not exists public.ncl_device_sessions (
  device_id text not null check (length(device_id) between 12 and 80),
  user_id uuid not null references public.ncl_app_users (user_id) on delete cascade,
  device_label text not null check (length(btrim(device_label)) between 1 and 60),
  created_at timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  primary key (device_id, user_id)
);

create index if not exists ncl_device_sessions_last_seen_idx
on public.ncl_device_sessions (last_seen desc);

alter table public.ncl_device_sessions enable row level security;
revoke all on public.ncl_device_sessions from anon, authenticated;
grant select, insert, update on public.ncl_device_sessions to authenticated;

drop policy if exists "ncl device sessions read own or admin" on public.ncl_device_sessions;
create policy "ncl device sessions read own or admin"
on public.ncl_device_sessions
for select to authenticated
using (user_id = (select auth.uid()) or (select public.ncl_user_is_admin()));

drop policy if exists "ncl device sessions insert own" on public.ncl_device_sessions;
create policy "ncl device sessions insert own"
on public.ncl_device_sessions
for insert to authenticated
with check (user_id = (select auth.uid()));

drop policy if exists "ncl device sessions update own" on public.ncl_device_sessions;
create policy "ncl device sessions update own"
on public.ncl_device_sessions
for update to authenticated
using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));
