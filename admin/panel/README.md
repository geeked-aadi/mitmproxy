# Admin panel

Vite + React + TypeScript + supabase-js. Reads the admin copy of the gateway's records
from Supabase with the **anon key** and an **admin login**; the service key never
reaches the browser.

## What it does

- **Login gate**: Supabase Auth email/password. A user is admitted only if
  `app_metadata.role === "admin"`; RLS enforces the same rule on every table.
- **Requests**: recent history by a normal query, then Realtime INSERT/UPDATE on
  `requests`. Filters: IP, user, host, verdict, date range, exact file SHA-256.
  If Realtime drops, a polling fallback keeps the table current and the header says so.
- **Detail**: reason, tier scores, per-signal shares, file hash, audit hash. The
  matched excerpt and the exact synthetic text are behind "Reveal" buttons, and each
  reveal writes `view_excerpt` / `view_synthetic` to `admin_actions`. Opening any
  flagged detail writes `view_flag`.
- **User page**: access state, per-IP activity, bad-credit timeline, flagged requests,
  recent requests, notes. Block/unblock writes `blocked_users` + `admin_actions`.
- **Online users**: from `user_activity`, with an admin-set window stored in
  `app_settings.online_window_minutes`.
- **Audit**: recent `admin_actions`.
- **Export**: CSV and JSONL of the current filtered rows; each export writes
  `export_requests`. JSONL never includes excerpt or synthetic text.

## Configure

```bash
cp admin/panel/.env.example admin/panel/.env
# set VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY
```

Create the admin user in Supabase Auth, then set the role:

```sql
update auth.users
set raw_app_meta_data = raw_app_meta_data || '{"role": "admin"}'::jsonb
where email = 'admin@example.org';
```

## Run

```bash
cd admin/panel
npm install
npm run dev        # http://localhost:5173
npm run build      # typecheck + production bundle in dist/
npm run typecheck  # tsc --noEmit
```

## Verified

- `npm run build` and `npm run typecheck` pass (TypeScript strict).
- The data layer is exercised end to end against the local Postgres from
  `admin/supabase` by `admin/panel/tests/` (see the repo README): RLS blocks the anon
  role, admits the admin JWT, and the block/audit/activity writes land.

## Not verified here

- A live Supabase Realtime connection and Supabase Auth login need a real project;
  the panel has no offline mode. The Realtime *message shapes* are covered by
  `shared/tests/test_blocklist_client.py`, and the panel subscribes to the same
  `postgres_changes` events.
- Browser rendering was not inspected in a real browser in this environment: there is
  no display. The production bundle builds; visual QA is pending.
