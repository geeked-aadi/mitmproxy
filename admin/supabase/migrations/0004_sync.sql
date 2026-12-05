-- 0004_sync.sql — idempotent activity accounting and worker helpers.
--
-- The sync worker may retry a batch after a crash or an outage. Requests, flags and
-- credit rows are idempotent through their request_id primary/unique keys. Activity
-- is a counter, so a plain increment would double-count on retry. activity_credits
-- remembers which request_ids have already been counted; only newly inserted credits
-- change user_activity. That makes the whole sync exactly-once at the database level,
-- independent of the worker's checkpoints.

begin;

create table if not exists public.activity_credits (
    request_id text primary key,
    ip         text not null,
    seen_at    timestamptz not null,
    created_at timestamptz not null default now()
);

comment on table public.activity_credits is
    'One row per request counted in user_activity.request_count; makes retries idempotent.';

create index if not exists activity_credits_ip_idx on public.activity_credits (ip);

create or replace function public.sync_activity(p_items jsonb)
returns jsonb
language plpgsql
set search_path = ''
as $$
declare
    inserted_count integer := 0;
    item record;
begin
    if p_items is null or jsonb_typeof(p_items) <> 'array' then
        return jsonb_build_object('counted', 0);
    end if;

    for item in
        select
            (value ->> 'request_id') as request_id,
            (value ->> 'ip') as ip,
            (value ->> 'user') as user_name,
            (value ->> 'last_seen')::timestamptz as last_seen,
            (value ->> 'host') as host,
            (value ->> 'site') as site,
            (value ->> 'verdict') as verdict,
            coalesce((value ->> 'request_count')::bigint, 1) as request_count
        from jsonb_array_elements(p_items)
    loop
        if item.request_id is null or item.ip is null then
            continue;
        end if;

        insert into public.activity_credits (request_id, ip, seen_at)
        values (item.request_id, item.ip, coalesce(item.last_seen, now()))
        on conflict (request_id) do nothing;

        if found then
            inserted_count := inserted_count + 1;
            insert into public.user_activity as ua (
                ip, "user", last_seen, last_host, last_site, last_verdict, request_count
            )
            values (
                item.ip, item.user_name, coalesce(item.last_seen, now()),
                item.host, item.site, item.verdict, item.request_count
            )
            on conflict (ip) do update set
                "user" = coalesce(excluded."user", ua."user"),
                last_seen = greatest(ua.last_seen, excluded.last_seen),
                last_host = case when excluded.last_seen >= ua.last_seen
                                 then coalesce(excluded.last_host, ua.last_host)
                                 else ua.last_host end,
                last_site = case when excluded.last_seen >= ua.last_seen
                                 then coalesce(excluded.last_site, ua.last_site)
                                 else ua.last_site end,
                last_verdict = case when excluded.last_seen >= ua.last_seen
                                    then coalesce(excluded.last_verdict, ua.last_verdict)
                                    else ua.last_verdict end,
                request_count = ua.request_count + excluded.request_count,
                updated_at = now();
        end if;
    end loop;

    return jsonb_build_object('counted', inserted_count);
end;
$$;

comment on function public.sync_activity(jsonb) is
    'Idempotently count requests into user_activity; safe to call repeatedly with the same batch.';

revoke all on function public.sync_activity(jsonb) from public;
grant execute on function public.sync_activity(jsonb) to authenticated, service_role;

alter table public.activity_credits enable row level security;
alter table public.activity_credits force row level security;

drop policy if exists admin_all on public.activity_credits;
create policy admin_all on public.activity_credits for all to authenticated
    using (public.is_admin()) with check (public.is_admin());

grant select, insert, update, delete on public.activity_credits to authenticated;

commit;
