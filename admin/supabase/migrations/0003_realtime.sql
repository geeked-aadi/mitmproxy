-- 0003_realtime.sql — Realtime publication and panel-facing views.
--
-- Supabase Realtime streams INSERT/UPDATE on a table only when the table is in the
-- supabase_realtime publication. The panel subscribes to requests, flags and
-- user_activity, so those three are added. On a plain PostgreSQL cluster the
-- publication and the logical-replication prerequisites may not exist; the block is
-- guarded so the migration still applies for tests.

begin;

do $$
begin
    if not exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
        create publication supabase_realtime;
    end if;

    if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'requests'
    ) then
        alter publication supabase_realtime add table public.requests;
    end if;

    if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'flags'
    ) then
        alter publication supabase_realtime add table public.flags;
    end if;

    if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'user_activity'
    ) then
        alter publication supabase_realtime add table public.user_activity;
    end if;
exception
    when undefined_object then
        raise notice 'Realtime publication not available on this cluster; skipped.';
    when insufficient_privilege then
        raise notice 'Not privileged to alter supabase_realtime; skipped.';
end;
$$;

-- Panel settings: one row holding the online-users window and other admin knobs.
create table if not exists public.app_settings (
    key        text primary key,
    value      jsonb not null,
    updated_at timestamptz not null default now(),
    updated_by uuid
);

comment on table public.app_settings is 'Admin-adjustable panel settings; online_window_minutes controls presence.';

insert into public.app_settings (key, value)
values ('online_window_minutes', '5'::jsonb)
on conflict (key) do nothing;

alter table public.app_settings enable row level security;
alter table public.app_settings force row level security;

drop policy if exists admin_all on public.app_settings;
create policy admin_all on public.app_settings for all to authenticated
    using (public.is_admin()) with check (public.is_admin());

grant select, insert, update, delete on public.app_settings to authenticated;

-- Convenience views keep the panel queries small and consistent.
create or replace view public.v_recent_requests
with (security_invoker = true) as
select
    r.request_id, r.ts, r.client_ip, r."user", r.host, r.site, r.kind, r.file,
    r.mode, r.score, r.trust, r.tier0, r.tier1, r.tier2, r.signals,
    r.verdict, r.action, r.latency_ms, r.reason, r.bad_credit, r.bad_credit_delta,
    r.audit_hash,
    (r.excerpt is not null) as has_excerpt
from public.requests r
order by r.ts desc;

comment on view public.v_recent_requests is 'Panel list view: everything except the excerpt and synthetic text.';

create or replace view public.v_online_users
with (security_invoker = true) as
select a.ip, a."user", a.last_seen, a.last_host, a.last_site, a.last_verdict, a.request_count
from public.user_activity a;

revoke all on public.v_recent_requests, public.v_online_users from anon;
grant select on public.v_recent_requests, public.v_online_users to authenticated;

commit;
