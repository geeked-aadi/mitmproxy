-- 0010_dpdp_structured_logs.sql — Structured DPDP audit fields and PI correlation.
--
-- Additive and idempotent. Enriches public.dpdp_events with structured reason,
-- zero-PII findings array, synthetic_text sent to the user, parent_request_id,
-- and downstream Prompt Injection correlation (pi_request_id, pi_verdict, pi_reason).

begin;

alter table public.dpdp_events
    add column if not exists reason             text not null default '',
    add column if not exists findings           jsonb not null default '[]'::jsonb,
    add column if not exists synthetic_text     text,
    add column if not exists parent_request_id  text,
    add column if not exists pi_request_id      text,
    add column if not exists pi_verdict         text,
    add column if not exists pi_reason          text,
    add column if not exists stage              text not null default 'dpdp_scan';

alter table public.dpdp_events drop constraint if exists dpdp_events_outcome_check;
alter table public.dpdp_events add constraint dpdp_events_outcome_check check (
    outcome in (
        'HELD_PENDING_CONSENT',
        'MASKED_AND_SENT',
        'MASKED_BLOCKED_BY_PI',
        'CANCELLED',
        'SUPERSEDED',
        'CLEAN_ALLOWED',
        'CLEAN_BLOCKED_BY_PI',
        'PASSTHROUGH_DISABLED',
        'ERROR'
    )
);

create index if not exists dpdp_events_parent_req_idx on public.dpdp_events (parent_request_id)
    where parent_request_id is not null;
create index if not exists dpdp_events_pi_req_idx on public.dpdp_events (pi_request_id)
    where pi_request_id is not null;

comment on column public.dpdp_events.reason is
    'Exact zero-PII reason why the request/file was withheld, masked, cancelled, or allowed.';
comment on column public.dpdp_events.findings is
    'Structured zero-PII finding summaries (entity_type, location, line, masked_preview, source, confidence).';
comment on column public.dpdp_events.synthetic_text is
    'Exact synthetic Markdown reply delivered to the user for consent, cancellation, or error.';

commit;
