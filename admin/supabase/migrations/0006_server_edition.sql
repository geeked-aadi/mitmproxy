-- 0006_server_edition.sql — Server Edition additive fields and gateway health.
--
-- Everything here is additive and safe to re-run:
--   * requests gains the Server Edition diagnostic columns (flags, degraded,
--     partially_scanned, tier1_detail). Old producers that omit them project to
--     safe defaults, so replaying a pre-0006 spool file still works.
--   * gateway_status is a new table holding each heartbeat/health snapshot
--     (gateway + GPU telemetry) so the panel can show a Server health view and
--     alert on stale heartbeats.
--   * RLS: admin-only, matching the existing tables (see 0002_rls.sql helpers).
--
-- Run order: 0001 -> 0002 -> 0003 -> 0004 -> 0005 -> 0006.

begin;

-- ---------------------------------------------------------------------------
-- requests: Server Edition diagnostic columns. All nullable/defaulted so an
-- older sync worker (which does not set them) keeps inserting successfully.
-- ---------------------------------------------------------------------------
alter table public.requests
    add column if not exists flags              jsonb not null default '[]'::jsonb,
    add column if not exists degraded           boolean not null default false,
    add column if not exists partially_scanned  boolean not null default false,
    add column if not exists tier1_detail       jsonb;

comment on column public.requests.flags is
    'Server Edition flag labels (classifier_unstable, short_input_gated, unscored_language, hard_signal).';
comment on column public.requests.degraded is
    'True when inference was unavailable/degraded for this request.';
comment on column public.requests.partially_scanned is
    'True when the window budget truncated the scan.';
comment on column public.requests.tier1_detail is
    'Per-segment Tier 1/2 diagnostic summary; revoked from anon/authenticated like other content columns.';

-- ---------------------------------------------------------------------------
-- gateway_status: one row per heartbeat snapshot (gateway + host/GPU telemetry).
-- The local heartbeat writer owns the JSON; the sync worker pushes rows and the
-- panel reads the newest for the Server health view.
-- ---------------------------------------------------------------------------
create table if not exists public.gateway_status (
    id                  bigint generated always as identity primary key,
    ts                  timestamptz not null,
    host                text not null,
    gateway_version     text not null default '',
    status              text not null default 'ok',
    proxy_up            boolean not null default true,
    gateway_up          boolean not null default true,
    inference_provider  text not null default 'unknown',
    inference_fp16      boolean not null default false,
    inference_ready     boolean not null default false,
    degraded            boolean not null default false,
    fallback_reason     text not null default '',
    model_version       text not null default '',
    queue_depth         integer not null default 0,
    p50_ms              double precision,
    p95_ms              double precision,
    p99_ms              double precision,
    scans_total         bigint not null default 0,
    blocks_total        bigint not null default 0,
    flags_total         bigint not null default 0,
    partial_scan_count  bigint not null default 0,
    failed_count        bigint not null default 0,
    gpu_name            text not null default '',
    gpu_index           integer,
    gpu_util_pct        double precision,
    gpu_mem_used_mb     double precision,
    gpu_mem_total_mb    double precision,
    gpu_temp_c          double precision,
    gpu_power_w         double precision,
    gpu_power_limit_w   double precision,
    gpu_clock_sm_mhz    double precision,
    gpu_clock_mem_mhz   double precision,
    gpu_throttle_reasons jsonb not null default '[]'::jsonb,
    audit_queue_depth   integer not null default 0,
    audit_last_hash     text,
    sync_pending        integer not null default 0,
    spool_size          bigint not null default 0,
    sync_lag_ms         double precision,
    details             jsonb not null default '{}'::jsonb,
    constraint gateway_status_status_check check (status in ('ok', 'degraded', 'error')),
    constraint gateway_status_audit_hash_check check (audit_last_hash is null or audit_last_hash ~ '^[0-9a-f]{64}$')
);

alter table public.gateway_status
    add column if not exists proxy_up            boolean not null default true,
    add column if not exists gateway_up          boolean not null default true,
    add column if not exists partial_scan_count  bigint not null default 0,
    add column if not exists failed_count        bigint not null default 0,
    add column if not exists spool_size          bigint not null default 0,
    add column if not exists sync_lag_ms         double precision;

comment on table public.gateway_status is
    'Heartbeat snapshots from the gateway: inference readiness, latency, and NVIDIA GPU telemetry.';

create index if not exists gateway_status_ts_idx        on public.gateway_status (ts desc);
create index if not exists gateway_status_host_ts_idx   on public.gateway_status (host, ts desc);
create index if not exists gateway_status_status_ts_idx on public.gateway_status (status, ts desc);

-- RLS: the new table is created after 0002, so it needs its own policies/grants here.
-- Same model as the rest of the admin schema: admins read, the service key writes,
-- anonymous callers get nothing.
alter table public.gateway_status enable row level security;
alter table public.gateway_status force row level security;

drop policy if exists admin_read on public.gateway_status;
create policy admin_read on public.gateway_status for select to authenticated
    using (public.is_admin());

revoke all on public.gateway_status from anon;
grant select on public.gateway_status to authenticated;
grant select, insert, update, delete on public.gateway_status to service_role;
grant usage, select on all sequences in schema public to authenticated, service_role;

-- Server Edition: keep the panel feed live for the new health rows where realtime
-- is available (0003 added the other tables; ignore errors on plain Postgres).
do $$
begin
    begin
        alter publication supabase_realtime add table public.gateway_status;
    exception
        when undefined_object then null;   -- publication does not exist (plain Postgres)
        when duplicate_object then null;   -- already added
    end;
end
$$;

commit;
