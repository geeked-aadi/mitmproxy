-- 0009_dpdp_settings.sql — DPDP Privacy Layer feature toggle, masking mode, and audit events.
--
-- Additive and idempotent. Uses public.app_settings for the live admin toggle
-- (dpdp_enabled, dpdp_mask_mode) and creates public.dpdp_events to store non-PII
-- masking/consent records (masked tokens only, never raw PII).

begin;

-- Seed default DPDP settings in app_settings
insert into public.app_settings (key, value)
values
    ('dpdp_enabled', 'true'::jsonb),
    ('dpdp_mask_mode', '"MASK"'::jsonb)
on conflict (key) do nothing;

-- Ensure app_settings is in supabase_realtime so toggle changes propagate immediately
do $$
begin
    if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'app_settings'
    ) then
        alter publication supabase_realtime add table public.app_settings;
    end if;
exception
    when undefined_object then
        raise notice 'Realtime publication not available; skipped app_settings.';
    when insufficient_privilege then
        raise notice 'Not privileged to alter supabase_realtime; skipped app_settings.';
end;
$$;

-- ---------------------------------------------------------------------------
-- dpdp_events: non-PII DPDP consent & masking audit records.
-- Never stores raw PII — only entity_counts and masked_text ([MASKED_*]).
-- ---------------------------------------------------------------------------
create table if not exists public.dpdp_events (
    id            bigint generated always as identity primary key,
    request_id    text not null unique,
    ts            timestamptz not null default now(),
    client_ip     text not null,
    "user"        text,
    host          text not null,
    site          text not null,
    kind          text not null,
    file_name     text,
    entity_counts jsonb not null default '{}'::jsonb,
    masked_text   text,
    outcome       text not null,
    mask_mode     text not null default 'MASK',
    latency_ms    double precision,
    created_at    timestamptz not null default now(),
    constraint dpdp_events_kind_check check (kind in ('prompt', 'file')),
    constraint dpdp_events_outcome_check check (
        outcome in (
            'HELD_PENDING_CONSENT',
            'MASKED_AND_SENT',
            'CANCELLED',
            'PASSTHROUGH_DISABLED',
            'ERROR'
        )
    )
);

comment on table public.dpdp_events is
    'DPDP Privacy Layer consent and masking events. Stores masked tokens only, never raw PII.';

create index if not exists dpdp_events_ts_idx         on public.dpdp_events (ts desc);
create index if not exists dpdp_events_ip_ts_idx      on public.dpdp_events (client_ip, ts desc);
create index if not exists dpdp_events_outcome_ts_idx on public.dpdp_events (outcome, ts desc);

alter table public.dpdp_events enable row level security;
alter table public.dpdp_events force row level security;

drop policy if exists admin_read on public.dpdp_events;
create policy admin_read on public.dpdp_events for select to authenticated
    using (public.is_admin());

revoke all on public.dpdp_events from anon;
grant select on public.dpdp_events to authenticated;
grant select, insert, update, delete on public.dpdp_events to service_role;
grant usage, select on all sequences in schema public to authenticated, service_role;

do $$
begin
    if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'dpdp_events'
    ) then
        alter publication supabase_realtime add table public.dpdp_events;
    end if;
exception
    when undefined_object then
        raise notice 'Realtime publication not available; skipped dpdp_events.';
    when insufficient_privilege then
        raise notice 'Not privileged to alter supabase_realtime; skipped dpdp_events.';
end;
$$;

commit;
