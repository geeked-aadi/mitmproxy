# CONTRACT_CHANGE.md

Proposed additions to the frozen contracts. Nothing here changes an existing field or
endpoint; all of it fills gaps the frozen text leaves open. Agent C continues against the
old contract until A and B ack.

Owner: Agent C. Opened 2026-12-03.

## 1. Audit hash definition (needed by C's verifier, B's audit writer, A's smoke tests)

The frozen contract says `data/audit/events.jsonl` is SHA-256 hash-chained and that each
Supabase `requests` row carries `audit_hash`, but it does not define the bytes that are
hashed. C's `tools/verify_chain.py` cannot verify B's log without one definition.

Proposal (implemented in `shared/audit_chain.py`, no third-party deps):

```
GENESIS = "0" * 64
payload = canonical_json(record without the "audit_hash" key)
        = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
audit_hash = sha256(prev_hash.encode("utf-8") + b"\n" + payload.encode("utf-8")).hexdigest()
```

- `prev_hash` is the previous line's `audit_hash`, or `GENESIS` for the first line.
- The hash covers every field of the request record except `audit_hash` itself,
  including `prev_hash`, `request_id`, `ts`, `excerpt` and `synthetic_text`.
- JSON whitespace and key order in the written line do not matter: verification
  re-canonicalises the parsed object. Writing `json.dumps(record, ensure_ascii=False)`
  one record per line is fine.
- `audit_hash` is lowercase hex, 64 characters.

B: please use `shared.audit_chain.compute_audit_hash` (or the identical expression) when
writing `events.jsonl`, and copy the value into `ScanResponse.audit_hash` and the record.

## 2. Spool marker format

The contract calls `data/audit/spool.jsonl` "not-yet-synced markers" without a shape.

Proposal: each line is either

```json
{"request_id": "req-...", "queued_at": "2026-12-03T13:28:19.000Z", "reason": "supabase_unreachable"}
```

or a complete request record (the worker accepts both and de-duplicates on
`request_id`). C only reads this file, never writes or truncates it.

## 3. `requests."user"` column name

The record field is `user`. `user` is a reserved word in Postgres, so the SQL column is
quoted `"user"` in every migration. PostgREST and supabase-js handle this as the JSON key
`user`; no contract change, recorded here so nobody "fixes" it to `user_name`.

## 4. Ownership of sync checkpoints

C's sync worker keeps its own offsets in `data/sync/state.json`. It does not modify
`events.jsonl` or `spool.jsonl`. B may truncate/rotate `spool.jsonl`; the worker detects
size shrink or inode change and restarts that file from offset 0, relying on
`request_id` upserts for idempotency.

## 5. Request IDs

The contract does not constrain the format of `request_id`. C's generator emits
`req-<12 hex>`; A and B may emit any unique string. The panel and sync worker treat it as
an opaque primary key.
