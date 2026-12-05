-- 0002_rls.sql — Row Level Security.
--
-- Only an administrator may read or write the admin tables. The panel signs in with
-- Supabase Auth and sends the admin's JWT; the JWT carries
-- {"app_metadata": {"role": "admin"}}. The gateway, sync worker and blocklist client
-- use the service key, which bypasses RLS server-side and is never shipped to a browser.
--
-- These helpers read the PostgREST request GUCs directly instead of calling auth.*(),
-- so the same migration works on a plain PostgreSQL cluster used by the test suite.

begin;

-- On hosted Supabase these roles already exist; on a plain cluster the test harness
-- needs them. Creating a role is idempotent behind the catalog check.
do $$
begin
    if not exists (select 1 from pg_roles where rolname = 'anon') then
        create role anon nologin noinherit;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'authenticated') then
        create role authenticated nologin noinherit;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'service_role') then
        create role service_role nologin noinherit bypassrls;
    end if;
exception
    when insufficient_privilege then
        raise notice 'Cannot create roles (hosted Supabase); continuing.';
end;
$$;

grant usage on schema public to anon, authenticated, service_role;

create or replace function public.jwt_claims() returns jsonb
language sql stable
set search_path = ''
as $$
    select coalesce(
        nullif(current_setting('request.jwt.claims', true), '')::jsonb,
        '{}'::jsonb
    );
$$;

comment on function public.jwt_claims() is 'Parsed JWT claims for the current request; {} when unauthenticated.';

create or replace function public.current_actor_id() returns uuid
language sql stable
set search_path = ''
as $$
    select nullif(public.jwt_claims() ->> 'sub', '')::uuid;
$$;

create or replace function public.is_admin() returns boolean
language sql stable
set search_path = ''
as $$
    select coalesce(
        (public.jwt_claims() -> 'app_metadata' ->> 'role') = 'admin'
        or (public.jwt_claims() ->> 'role') = 'service_role',
        false
    );
$$;

comment on function public.is_admin() is 'True only for an authenticated admin JWT or the service role.';

-- Defence in depth: an unauthenticated request cannot reach a table even if a policy
-- is later written loosely.
revoke all on function public.jwt_claims() from public;
revoke all on function public.current_actor_id() from public;
revoke all on function public.is_admin() from public;
grant execute on function public.jwt_claims() to authenticated, service_role;
grant execute on function public.current_actor_id() to authenticated, service_role;
grant execute on function public.is_admin() to authenticated, service_role;

alter table public.users          enable row level security;
alter table public.requests       enable row level security;
alter table public.flags          enable row level security;
alter table public.credit_events  enable row level security;
alter table public.user_activity  enable row level security;
alter table public.blocked_users  enable row level security;
alter table public.admin_actions  enable row level security;

-- Force RLS even for the table owner in local clusters. On hosted Supabase the owner
-- is a superuser-ish role used only by migrations; this keeps local tests honest.
alter table public.users          force row level security;
alter table public.requests       force row level security;
alter table public.flags          force row level security;
alter table public.credit_events  force row level security;
alter table public.user_activity  force row level security;
alter table public.blocked_users  force row level security;
alter table public.admin_actions  force row level security;

do $$
declare
    tbl text;
begin
    foreach tbl in array array[
        'users', 'flags', 'credit_events',
        'user_activity', 'blocked_users', 'admin_actions'
    ]
    loop
        execute format('drop policy if exists admin_all on public.%I', tbl);
        execute format(
            'create policy admin_all on public.%I for all to authenticated '
            'using (public.is_admin()) with check (public.is_admin())',
            tbl
        );
    end loop;
end;
$$;

-- Anonymous users get no policy at all: every statement is denied by RLS.
revoke all on public.users, public.requests, public.flags, public.credit_events,
    public.user_activity, public.blocked_users, public.admin_actions
    from anon;
grant select, insert, update, delete on public.users, public.flags,
    public.credit_events, public.user_activity, public.blocked_users, public.admin_actions
    to authenticated;
grant select on public.requests to authenticated;

-- requests is written only by the sync worker (service key, which bypasses RLS).
-- The panel reads it; it cannot insert or rewrite history.
drop policy if exists admin_all on public.requests;
drop policy if exists admin_read on public.requests;
create policy admin_read on public.requests for select to authenticated
    using (public.is_admin());

-- Sequences used by the identity columns must be readable by authenticated.
grant usage, select on all sequences in schema public to authenticated, service_role;

-- The service key is used by the sync worker and the blocklist client. It bypasses
-- RLS, but still needs table privileges on a plain cluster.
grant select, insert, update, delete on all tables in schema public to service_role;

commit;
