-- 0005_credit_compensation.sql — support compensating bad-credit reversal rows in credit_events
-- without modifying requests or rewriting the hash-chained audit log.

begin;

alter table public.credit_events
    drop constraint if exists credit_events_request_id_fkey;

alter table public.credit_events
    drop constraint if exists credit_events_severity_check;

alter table public.credit_events
    add constraint credit_events_severity_check
    check (severity in ('flag', 'block', 'reversal'));

alter table public.credit_events
    add column if not exists reversed_request_id text
    references public.requests (request_id) on delete cascade;

create index if not exists credit_events_reversed_request_idx
    on public.credit_events (reversed_request_id)
    where reversed_request_id is not null;

comment on column public.credit_events.reversed_request_id is
    'For severity=reversal compensating rows, links back to the original requests.request_id.';

commit;
