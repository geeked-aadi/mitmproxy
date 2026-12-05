-- 0001_schema.sql — Prompt Injection Gateway admin schema.
--
-- This is the cloud-side copy of the gateway's records. The local hash-chained
-- data/audit/events.jsonl remains the source of truth; every requests row carries
-- audit_hash so the panel and tools/verify_chain.py can compare the two.
--
-- Run order: 0001 -> 0002 -> 0003. Safe to re-run on a fresh database.
-- Works on hosted Supabase and on a plain PostgreSQL 14+ cluster (the RLS helpers
-- read JWT claims from the usual PostgREST GUCs, so no auth schema is required).

begin;

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------------
-- users: IP -> person mapping. Owner of the YAML is Agent B (config/users.yaml);
-- Agent C's sync worker mirrors it here. The panel edits notes only.
-- ---------------------------------------------------------------------------
create table if not exists public.users (
    ip            text primary key,
    user_name     text not null,
    notes         text not null default '',
    source        text not null default 'users.yaml',
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    constraint users_ip_not_blank check (length(btrim(ip)) > 0),
    constraint users_name_not_blank check (length(btrim(user_name)) > 0)
);

comment on table public.users is 'IP address to person mapping, mirrored from config/users.yaml.';

-- ---------------------------------------------------------------------------
-- requests: exactly the frozen request record, one row per request_id.
-- "user" is a reserved word, so it is quoted everywhere.
-- ---------------------------------------------------------------------------
create table if not exists public.requests (
    request_id        text primary key,
    ts                timestamptz not null,
    client_ip         text not null,
    "user"            text,
    host              text not null,
    site              text not null,
    kind              text not null,
    file              jsonb,
    mode              text not null,
    score             double precision not null default 0,
    trust             double precision not null default 0,
    tier0             jsonb not null default '{"hit": false, "rules": []}'::jsonb,
    tier1             double precision,
    tier2             double precision,
    signals           jsonb not null default '[]'::jsonb,
    verdict           text not null,
    action            text not null,
    latency_ms        double precision,
    reason            text not null default '',
    bad_credit        double precision not null default 0,
    bad_credit_delta  double precision not null default 0,
    excerpt           text,
    synthetic_text    text,
    prev_hash         text not null,
    audit_hash        text not null,
    synced_at         timestamptz not null default now(),
    constraint requests_site_check check (site in ('chatgpt', 'claude', 'gemini', 'api')),
    constraint requests_kind_check check (kind in ('prompt', 'file')),
    constraint requests_mode_check check (mode in ('MONITOR', 'ENFORCE')),
    constraint requests_verdict_check check (verdict in ('ALLOW', 'FLAG', 'BLOCK')),
    constraint requests_action_check check (action in ('forward', 'warn_forward', 'synthetic_reply', '403')),
    constraint requests_audit_hash_check check (audit_hash ~ '^[0-9a-f]{64}$'),
    constraint requests_prev_hash_check check (prev_hash ~ '^[0-9a-f]{64}$')
);

comment on table public.requests is
    'One row per scanned request; identical fields to the local request record. audit_hash links to events.jsonl.';

create index if not exists requests_ts_idx          on public.requests (ts desc);
create index if not exists requests_ip_ts_idx       on public.requests (client_ip, ts desc);
create index if not exists requests_user_ts_idx     on public.requests ("user", ts desc);
create index if not exists requests_host_ts_idx     on public.requests (host, ts desc);
create index if not exists requests_verdict_ts_idx  on public.requests (verdict, ts desc);
create index if not exists requests_audit_hash_idx  on public.requests (audit_hash);
create index if not exists requests_file_sha_idx    on public.requests ((file ->> 'sha256'));
create index if not exists requests_tier0_hit_idx   on public.requests (((tier0 ->> 'hit')::boolean)) where verdict <> 'ALLOW';

-- ---------------------------------------------------------------------------
-- flags: the reviewable evidence for a FLAG or BLOCK. One row per request.
-- ---------------------------------------------------------------------------
create table if not exists public.flags (
    id          bigint generated always as identity primary key,
    request_id  text not null unique references public.requests (request_id) on delete cascade,
    ts          timestamptz not null,
    client_ip   text not null,
    "user"      text,
    host        text not null,
    category    text not null default 'prompt_injection',
    reason      text not null default '',
    excerpt     text,
    score       double precision not null default 0,
    verdict     text not null,
    reviewed    boolean not null default false,
    reviewed_by uuid,
    reviewed_at timestamptz,
    created_at  timestamptz not null default now(),
    constraint flags_verdict_check check (verdict in ('FLAG', 'BLOCK'))
);

comment on table public.flags is 'Reason and matched excerpt for flagged/blocked requests; unique on request_id for idempotent upserts.';

create index if not exists flags_ts_idx      on public.flags (ts desc);
create index if not exists flags_ip_ts_idx   on public.flags (client_ip, ts desc);
create index if not exists flags_open_idx    on public.flags (reviewed, ts desc);

-- ---------------------------------------------------------------------------
-- credit_events: severity-weighted bad-credit changes per request.
-- ---------------------------------------------------------------------------
create table if not exists public.credit_events (
    id          bigint generated always as identity primary key,
    request_id  text not null unique references public.requests (request_id) on delete cascade,
    ts          timestamptz not null,
    client_ip   text not null,
    "user"      text,
    delta       double precision not null,
    total_after double precision not null,
    severity    text not null default 'block',
    reason      text not null default '',
    created_at  timestamptz not null default now(),
    constraint credit_events_severity_check check (severity in ('flag', 'block'))
);

comment on table public.credit_events is 'Bad-credit timeline. delta is the change caused by the request, total_after the running count.';

create index if not exists credit_events_ip_ts_idx on public.credit_events (client_ip, ts desc);
create index if not exists credit_events_ts_idx    on public.credit_events (ts desc);

-- ---------------------------------------------------------------------------
-- user_activity: last-seen and last-host per IP, batched by the sync worker.
-- Presence is gateway activity only; browsers never talk to Supabase.
-- ---------------------------------------------------------------------------
create table if not exists public.user_activity (
    ip            text primary key,
    "user"        text,
    last_seen     timestamptz not null,
    last_host     text,
    last_site     text,
    last_verdict  text,
    request_count bigint not null default 0,
    updated_at    timestamptz not null default now()
);

comment on table public.user_activity is 'Per-IP last-seen data used for the online-users view.';

create index if not exists user_activity_last_seen_idx on public.user_activity (last_seen desc);
create index if not exists user_activity_user_idx      on public.user_activity ("user");

-- ---------------------------------------------------------------------------
-- blocked_users: presence of an active row blocks the IP. Soft-deleted on
-- unblock so the blocklist client and the panel keep a stable history.
-- ---------------------------------------------------------------------------
create table if not exists public.blocked_users (
    ip           text primary key,
    "user"       text,
    reason       text not null default 'blocked by administrator',
    active       boolean not null default true,
    blocked_by   uuid,
    blocked_at   timestamptz not null default now(),
    unblocked_by uuid,
    unblocked_at timestamptz,
    notes        text not null default ''
);

comment on table public.blocked_users is 'Active rows are enforced by the proxy blocklist client. Unblock sets active=false.';

create index if not exists blocked_users_active_idx on public.blocked_users (active) where active;

-- ---------------------------------------------------------------------------
-- admin_actions: every control action and every view of flagged content.
-- ---------------------------------------------------------------------------
create table if not exists public.admin_actions (
    id           bigint generated always as identity primary key,
    ts           timestamptz not null default now(),
    actor_id     uuid,
    actor_email  text,
    action       text not null,
    target_ip    text,
    target_user  text,
    request_id   text,
    note         text,
    metadata     jsonb not null default '{}'::jsonb,
    constraint admin_actions_action_check check (action in (
        'login', 'logout', 'block_user', 'unblock_user', 'view_flag', 'view_excerpt',
        'view_synthetic', 'edit_user_notes', 'export_requests', 'update_settings',
        'review_flag', 'other'
    ))
);

comment on table public.admin_actions is 'Who did what and when, including every view of flagged content.';

create index if not exists admin_actions_ts_idx     on public.admin_actions (ts desc);
create index if not exists admin_actions_actor_idx  on public.admin_actions (actor_id, ts desc);
create index if not exists admin_actions_target_idx on public.admin_actions (target_ip, ts desc);
create index if not exists admin_actions_req_idx    on public.admin_actions (request_id);

-- ---------------------------------------------------------------------------
-- updated_at maintenance.
-- ---------------------------------------------------------------------------
create or replace function public.touch_updated_at() returns trigger
language plpgsql
set search_path = ''
as $$
begin
    new.updated_at := now();
    return new;
end;
$$;

drop trigger if exists users_touch on public.users;
create trigger users_touch before update on public.users
    for each row execute function public.touch_updated_at();

drop trigger if exists user_activity_touch on public.user_activity;
create trigger user_activity_touch before update on public.user_activity
    for each row execute function public.touch_updated_at();

commit;
