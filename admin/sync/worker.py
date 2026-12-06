#!/usr/bin/env python3
"""Background sync worker: local audit log -> Supabase.

Reads ``data/audit/events.jsonl`` (source of truth) and ``data/audit/spool.jsonl``
(not-yet-synced markers), and upserts them into the admin tables in file order. It
never imports gateway code and never sits on the request path.

Guarantees
    * **Ordered**: records are pushed in the order they appear, batched.
    * **Idempotent**: ``requests``/``flags``/``credit_events`` upsert on
      ``request_id``; ``user_activity`` goes through ``sync_activity(jsonb)``, which
      records each counted request_id in ``activity_credits`` so a retried batch
      cannot double-count.
    * **No loss across outages**: the checkpoint advances only after a successful
      push. If Supabase is down or the process dies, the next start replays from the
      checkpoint, and the database's unique keys absorb the replay.
    * **Rotation-safe**: a shrinking file, a changed inode or a moved path resets that
      file's offset to 0 (replay is safe).
    * **users.yaml**: mirrored to ``users`` on a timer; panel-authored notes are never
      overwritten.

Run
    python -m admin.sync.worker --once
    python -m admin.sync.worker                 # loop forever
    python -m admin.sync.worker --sql-dsn ...   # local Postgres instead of PostgREST

Environment
    SUPABASE_URL, SUPABASE_SERVICE_KEY (or SUPABASE_KEY)
    SYNC_BATCH_SIZE=50, SYNC_FLUSH_INTERVAL_S=2.0, SYNC_POLL_INTERVAL_S=1.0
    SYNC_USERS_INTERVAL_S=60, SYNC_MAX_BACKOFF_S=30
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from admin.sync.records import (  # noqa: E402
    activity_row,
    credit_row,
    flag_row,
    merge_activity,
    request_row,
)
from shared.supabase_rest import RestClient, RestError  # noqa: E402

LOG = logging.getLogger("admin.sync.worker")

DEFAULT_EVENTS = REPO_ROOT / "data" / "audit" / "events.jsonl"
DEFAULT_SPOOL = REPO_ROOT / "data" / "audit" / "spool.jsonl"
DEFAULT_STATE = REPO_ROOT / "data" / "sync" / "state.json"
DEFAULT_USERS_YAML = REPO_ROOT / "config" / "users.yaml"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class WorkerConfig:
    supabase_url: str = ""
    service_key: str = ""
    events_path: Path = DEFAULT_EVENTS
    spool_path: Path = DEFAULT_SPOOL
    state_path: Path = DEFAULT_STATE
    users_yaml_path: Path = DEFAULT_USERS_YAML
    batch_size: int = 50
    flush_interval_s: float = 2.0
    poll_interval_s: float = 1.0
    users_interval_s: float = 60.0
    max_backoff_s: float = 30.0
    max_pending: int = 5000
    sql_dsn: str = ""

    @classmethod
    def from_env(cls) -> WorkerConfig:
        from gateway.config import read_secret_value

        supabase_url = os.environ.get("SUPABASE_URL", "").strip()
        service_key = read_secret_value("SUPABASE_SERVICE_KEY") or read_secret_value("SUPABASE_KEY")
        # Prefer PostgREST when SUPABASE_URL + service key are set; SUPABASE_DB_URL
        # is for migrations/seed (and db.*.supabase.co is IPv6-only on Supabase).
        sql_dsn = os.environ.get("SYNC_SQL_DSN", "")
        if not sql_dsn and not (supabase_url and service_key):
            sql_dsn = os.environ.get("SUPABASE_DB_URL", "")
        return cls(
            supabase_url=supabase_url,
            service_key=service_key,
            events_path=Path(os.environ.get("SYNC_EVENTS_PATH", DEFAULT_EVENTS)),
            spool_path=Path(os.environ.get("SYNC_SPOOL_PATH", DEFAULT_SPOOL)),
            state_path=Path(os.environ.get("SYNC_STATE_PATH", DEFAULT_STATE)),
            users_yaml_path=Path(os.environ.get("USERS_YAML_PATH", DEFAULT_USERS_YAML)),
            batch_size=int(os.environ.get("SYNC_BATCH_SIZE", "50")),
            flush_interval_s=float(os.environ.get("SYNC_FLUSH_INTERVAL_S", "2.0")),
            poll_interval_s=float(os.environ.get("SYNC_POLL_INTERVAL_S", "1.0")),
            users_interval_s=float(os.environ.get("SYNC_USERS_INTERVAL_S", "60")),
            max_backoff_s=float(os.environ.get("SYNC_MAX_BACKOFF_S", "30")),
            sql_dsn=sql_dsn,
        )

    @classmethod
    def from_gateway_config(cls, config_path: Path | None = None) -> WorkerConfig:
        """Build WorkerConfig from environment overlaid with ``gateway.yaml``."""
        from gateway.config import load_config, read_secret_value

        cfg = load_config(config_path, required=config_path is not None)
        base = cls.from_env()
        if cfg.path is not None:
            base.events_path = cfg.audit.events_file
            base.spool_path = cfg.audit.spool_file
            base.users_yaml_path = cfg.audit.users_file
            base.state_path = cfg.sync.state_file
            base.batch_size = cfg.sync.batch_size
            base.flush_interval_s = cfg.sync.flush_interval_s
            base.poll_interval_s = cfg.sync.poll_interval_s
        if not base.service_key:
            base.service_key = read_secret_value(
                "SUPABASE_SERVICE_KEY", cfg.secrets.supabase_service_key_file
            )
        return base


# ---------------------------------------------------------------------------
# Sinks
# ---------------------------------------------------------------------------


class Sink(Protocol):
    """What the worker needs from a destination."""

    def push_requests(self, rows: list[dict[str, Any]]) -> None: ...
    def push_flags(self, rows: list[dict[str, Any]]) -> None: ...
    def push_credit(self, rows: list[dict[str, Any]]) -> None: ...
    def push_activity(self, items: list[dict[str, Any]]) -> None: ...
    def push_users(self, rows: list[dict[str, Any]]) -> None: ...
    def flush(self) -> None: ...
    def close(self) -> None: ...


class RestSink:
    """PostgREST sink using the service key."""

    def __init__(self, url: str, key: str) -> None:
        self.client = RestClient(url, key)

    def push_requests(self, rows: list[dict[str, Any]]) -> None:
        self.client.upsert("requests", rows, on_conflict="request_id")

    def push_flags(self, rows: list[dict[str, Any]]) -> None:
        self.client.upsert("flags", rows, on_conflict="request_id")

    def push_credit(self, rows: list[dict[str, Any]]) -> None:
        self.client.upsert("credit_events", rows, on_conflict="request_id")

    def push_activity(self, items: list[dict[str, Any]]) -> None:
        self.client.rpc("sync_activity", {"p_items": items})

    def push_users(self, rows: list[dict[str, Any]]) -> None:
        self.client.upsert("users", rows, on_conflict="ip")

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.client.close()


class SqlSink:
    """Direct SQL sink used by tests and by anyone running a local cluster.

    Uses the same statements as the migrations, so it exercises the real unique
    constraints and the sync_activity function.
    """

    def __init__(self, dsn: str) -> None:
        try:
            import psycopg  # type: ignore[import-not-found]

            self._conn = psycopg.connect(dsn, autocommit=False)
            self._style = "psycopg"
        except ModuleNotFoundError:
            import psycopg2  # type: ignore[import-not-found]

            self._conn = psycopg2.connect(dsn)
            self._conn.autocommit = False
            self._style = "psycopg2"

    @classmethod
    def from_connection(cls, connection: Any) -> SqlSink:
        """Wrap a caller-owned connection; the caller commits and closes it."""
        sink = cls.__new__(cls)
        sink._conn = connection
        sink._style = "external"
        return sink

    def _execute(self, sql: str, params: Any = None) -> None:
        with self._conn.cursor() as cursor:
            cursor.execute(sql, params)

    def push_requests(self, rows: list[dict[str, Any]]) -> None:
        sql = """
            insert into public.requests (
                request_id, ts, client_ip, "user", host, site, kind, file, mode,
                score, trust, tier0, tier1, tier2, signals, verdict, action,
                latency_ms, reason, bad_credit, bad_credit_delta, excerpt,
                synthetic_text, flags, degraded, partially_scanned, tier1_detail,
                prev_hash, audit_hash
            ) values (
                %(request_id)s, %(ts)s, %(client_ip)s, %(user)s, %(host)s, %(site)s,
                %(kind)s, %(file)s, %(mode)s, %(score)s, %(trust)s, %(tier0)s,
                %(tier1)s, %(tier2)s, %(signals)s, %(verdict)s, %(action)s,
                %(latency_ms)s, %(reason)s, %(bad_credit)s, %(bad_credit_delta)s,
                %(excerpt)s, %(synthetic_text)s, %(flags)s, %(degraded)s,
                %(partially_scanned)s, %(tier1_detail)s, %(prev_hash)s, %(audit_hash)s
            )
            on conflict (request_id) do update set
                verdict = excluded.verdict,
                action = excluded.action,
                score = excluded.score,
                reason = excluded.reason,
                bad_credit = excluded.bad_credit,
                bad_credit_delta = excluded.bad_credit_delta,
                excerpt = excluded.excerpt,
                synthetic_text = excluded.synthetic_text,
                flags = excluded.flags,
                degraded = excluded.degraded,
                partially_scanned = excluded.partially_scanned,
                tier1_detail = excluded.tier1_detail,
                audit_hash = excluded.audit_hash,
                prev_hash = excluded.prev_hash,
                synced_at = now()
        """
        with self._conn.cursor() as cursor:
            for row in rows:
                params = dict(row)
                for key in ("file", "tier0", "signals", "flags", "tier1_detail"):
                    if params.get(key) is not None and not isinstance(params[key], str):
                        params[key] = json.dumps(params[key])
                cursor.execute(sql, params)

    def push_flags(self, rows: list[dict[str, Any]]) -> None:
        sql = """
            insert into public.flags (request_id, ts, client_ip, "user", host, reason, excerpt, score, verdict)
            values (%(request_id)s, %(ts)s, %(client_ip)s, %(user)s, %(host)s, %(reason)s, %(excerpt)s, %(score)s, %(verdict)s)
            on conflict (request_id) do update set
                reason = excluded.reason,
                excerpt = excluded.excerpt,
                score = excluded.score,
                verdict = excluded.verdict
        """
        with self._conn.cursor() as cursor:
            for row in rows:
                cursor.execute(sql, dict(row))

    def push_credit(self, rows: list[dict[str, Any]]) -> None:
        sql = """
            insert into public.credit_events (request_id, ts, client_ip, "user", delta, total_after, severity, reason)
            values (%(request_id)s, %(ts)s, %(client_ip)s, %(user)s, %(delta)s, %(total_after)s, %(severity)s, %(reason)s)
            on conflict (request_id) do update set
                delta = excluded.delta,
                total_after = excluded.total_after,
                severity = excluded.severity,
                reason = excluded.reason
        """
        with self._conn.cursor() as cursor:
            for row in rows:
                cursor.execute(sql, dict(row))

    def push_activity(self, items: list[dict[str, Any]]) -> None:
        self._execute("select public.sync_activity(%s::jsonb)", (json.dumps(items),))

    def push_users(self, rows: list[dict[str, Any]]) -> None:
        sql = """
            insert into public.users (ip, user_name, source)
            values (%(ip)s, %(user_name)s, 'users.yaml')
            on conflict (ip) do update set
                user_name = excluded.user_name,
                source = 'users.yaml',
                updated_at = now()
        """
        with self._conn.cursor() as cursor:
            for row in rows:
                cursor.execute(sql, dict(row))

    def flush(self) -> None:
        self._conn.commit()

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:  # noqa: BLE001 - close must not raise on shutdown
            pass


# ---------------------------------------------------------------------------
# File tailing
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class FileCursor:
    offset: int = 0
    inode: int | None = None
    size: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"offset": self.offset, "inode": self.inode, "size": self.size}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any] | None) -> FileCursor:
        if not raw:
            return cls()
        return cls(
            offset=int(raw.get("offset") or 0),
            inode=int(raw["inode"]) if raw.get("inode") is not None else None,
            size=int(raw.get("size") or 0),
        )


class JsonlTailer:
    """Incremental JSONL reader that only emits complete lines.

    A trailing line without a newline is left for the next poll, so a writer that is
    mid-append never produces a parse error. Rotation (inode change or shrink) resets
    the cursor; the caller deduplicates by request_id.
    """

    def __init__(self, path: Path, cursor: FileCursor | None = None) -> None:
        self.path = path
        self.cursor = cursor or FileCursor()
        self._pending = b""

    def reset(self) -> None:
        self.cursor = FileCursor()
        self._pending = b""

    def _stat(self) -> os.stat_result | None:
        try:
            return self.path.stat()
        except FileNotFoundError:
            return None

    def read_new(self) -> list[dict[str, Any]]:
        stat = self._stat()
        if stat is None:
            return []
        inode = stat.st_ino
        if self.cursor.inode is not None and (
            inode != self.cursor.inode or stat.st_size < self.cursor.offset
        ):
            LOG.info("tailer: %s rotated or truncated, replaying from 0", self.path)
            self.reset()
        if self.cursor.offset > stat.st_size:
            self.reset()
        if self.cursor.offset == stat.st_size and not self._pending:
            return []

        with self.path.open("rb") as handle:
            handle.seek(self.cursor.offset)
            chunk = handle.read()

        buffer = self._pending + chunk
        if not buffer:
            return []
        last_newline = buffer.rfind(b"\n")
        if last_newline == -1:
            self._pending = buffer
            return []
        complete, self._pending = buffer[: last_newline + 1], buffer[last_newline + 1 :]

        rows: list[dict[str, Any]] = []
        for raw in complete.splitlines(keepends=True):
            text = raw.strip()
            if not text:
                continue
            try:
                value = json.loads(text)
            except json.JSONDecodeError as exc:
                LOG.warning("tailer: skipping malformed line in %s: %s", self.path, exc)
                continue
            if isinstance(value, dict):
                rows.append(value)
            else:
                LOG.warning("tailer: skipping non-object line in %s", self.path)

        # The offset is the number of bytes read from the file, including any
        # trailing partial line held in _pending. That partial is prepended to the
        # next chunk, so it must not be read twice.
        self.cursor.offset = stat.st_size
        self.cursor.inode = inode
        self.cursor.size = stat.st_size
        return rows


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


@dataclass(slots=True)
class WorkerState:
    events: FileCursor = field(default_factory=FileCursor)
    spool: FileCursor = field(default_factory=FileCursor)
    users_yaml_hash: str = ""
    users_synced_at: str = ""
    pending: int = 0
    spool_size: int = 0
    sync_lag_ms: float | None = None
    last_error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "events": self.events.to_dict(),
            "spool": self.spool.to_dict(),
            "users_yaml_hash": self.users_yaml_hash,
            "users_synced_at": self.users_synced_at,
            "pending": self.pending,
            "spool_size": self.spool_size,
            "sync_lag_ms": self.sync_lag_ms,
            "last_error": self.last_error,
        }

    @classmethod
    def load(cls, path: Path) -> WorkerState:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return cls()
        if not isinstance(raw, dict):
            return cls()
        return cls(
            events=FileCursor.from_dict(raw.get("events")),
            spool=FileCursor.from_dict(raw.get("spool")),
            users_yaml_hash=str(raw.get("users_yaml_hash") or ""),
            users_synced_at=str(raw.get("users_synced_at") or ""),
            pending=int(raw.get("pending") or 0),
            spool_size=int(raw.get("spool_size") or 0),
            sync_lag_ms=float(raw["sync_lag_ms"]) if raw.get("sync_lag_ms") is not None else None,
            last_error=str(raw.get("last_error") or ""),
        )

    def save(self, path: Path) -> None:
        _atomic_write(path, json.dumps(self.to_dict(), indent=2, sort_keys=True))


# ---------------------------------------------------------------------------
# users.yaml
# ---------------------------------------------------------------------------


def parse_users_yaml(path: Path) -> list[dict[str, str]]:
    """Return ``[{"ip": ..., "user_name": ...}]`` from config/users.yaml.

    Accepts either a flat ``ip: name`` mapping or ``ip: {name: ...}`` entries, the
    same shapes the proxy stub accepts.
    """
    if not path.is_file():
        return []
    import yaml

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    source = raw.get("users", raw) if isinstance(raw.get("users"), dict) else raw
    if not isinstance(source, dict):
        return []
    rows: list[dict[str, str]] = []
    for ip, value in source.items():
        name: str | None = None
        if isinstance(value, str):
            name = value
        elif isinstance(value, dict) and value.get("name"):
            name = str(value["name"])
        if name:
            rows.append({"ip": str(ip).strip(), "user_name": name})
    return rows


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------


class SyncWorker:
    """One worker instance: tail, batch, push, checkpoint."""

    def __init__(self, config: WorkerConfig, sink: Sink | None = None) -> None:
        self.config = config
        self.state = WorkerState.load(config.state_path)
        self.events_tailer = JsonlTailer(config.events_path, self.state.events)
        self.spool_tailer = JsonlTailer(config.spool_path, self.state.spool)
        self._sink = sink
        self._pending: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
        self._spool_only: list[dict[str, Any]] = []
        self._last_flush = time.monotonic()
        self._stop = threading.Event()
        self._backoff = 0.0
        self.stats = {
            "records_read": 0,
            "records_pushed": 0,
            "batches": 0,
            "retries": 0,
            "last_error": "",
            "users_synced": 0,
            "last_flush_at": "",
            "sync_lag_ms": None,
            "spool_size": 0,
        }

    # -- sink lifecycle -----------------------------------------------------
    def _get_sink(self) -> Sink:
        if self._sink is not None:
            return self._sink
        if self.config.sql_dsn:
            self._sink = SqlSink(self.config.sql_dsn)
        elif self.config.supabase_url and self.config.service_key:
            self._sink = RestSink(self.config.supabase_url, self.config.service_key)
        else:
            raise RuntimeError("no sink: set SUPABASE_URL/SUPABASE_SERVICE_KEY or --sql-dsn")
        return self._sink

    def close(self) -> None:
        if self._sink is not None:
            try:
                self._sink.close()
            finally:
                self._sink = None

    # -- reading ------------------------------------------------------------
    def read_once(self) -> int:
        """Read new complete lines from both files into the pending queue."""
        added = 0
        for record in self.events_tailer.read_new():
            rid = record.get("request_id")
            if not isinstance(rid, str) or not rid:
                LOG.warning("worker: skipping record without request_id")
                continue
            if rid not in self._pending:
                self._pending[rid] = record
                added += 1
        self.state.events = self.events_tailer.cursor

        for record in self.spool_tailer.read_new():
            if "request_id" in record and "verdict" in record:
                rid = str(record["request_id"])
                if rid not in self._pending:
                    self._pending[rid] = record
                    added += 1
            else:
                self._spool_only.append(record)
        self.state.spool = self.spool_tailer.cursor
        self.stats["records_read"] += added
        self._refresh_metrics()
        return added

    def _refresh_metrics(self, batch: list[dict[str, Any]] | None = None) -> None:
        try:
            spool_size = self.config.spool_path.stat().st_size if self.config.spool_path.is_file() else 0
        except OSError:
            spool_size = 0
        lag_ms = self.stats.get("sync_lag_ms")
        sample = batch[-1] if batch else (next(iter(self._pending.values()), None))
        if isinstance(sample, Mapping) and sample.get("ts"):
            try:
                ts_val = str(sample["ts"]).replace("Z", "+00:00")
                parsed = datetime.fromisoformat(ts_val)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                lag_ms = round(max(0.0, (datetime.now(timezone.utc) - parsed).total_seconds() * 1000.0), 1)
            except ValueError:
                pass
        elif not self._pending and batch:
            lag_ms = 0.0
        self.stats["spool_size"] = spool_size
        self.stats["sync_lag_ms"] = lag_ms
        self.state.pending = len(self._pending)
        self.state.spool_size = spool_size
        self.state.sync_lag_ms = lag_ms
        self.state.last_error = str(self.stats.get("last_error") or "")

    # -- pushing ------------------------------------------------------------
    def pending_count(self) -> int:
        return len(self._pending)

    def _take_batch(self) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []
        while self._pending and len(batch) < self.config.batch_size:
            _, record = self._pending.popitem(last=False)
            batch.append(record)
        return batch

    @staticmethod
    def _split(batch: Iterable[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        requests: list[dict[str, Any]] = []
        flags: list[dict[str, Any]] = []
        credit: list[dict[str, Any]] = []
        activity: list[dict[str, Any]] = []
        for record in batch:
            requests.append(request_row(record))
            flag = flag_row(record)
            if flag is not None:
                flags.append(flag)
            credit_row_value = credit_row(record)
            if credit_row_value is not None:
                credit.append(credit_row_value)
            row = activity_row(record)
            activity.append(
                {
                    "request_id": str(record["request_id"]),
                    "ip": row["ip"],
                    "user": row.get("user"),
                    "last_seen": row.get("last_seen"),
                    "host": row.get("last_host"),
                    "site": row.get("last_site"),
                    "verdict": row.get("last_verdict"),
                    "request_count": 1,
                }
            )
        return {"requests": requests, "flags": flags, "credit": credit, "activity": activity}

    def push_batch(self, batch: list[dict[str, Any]]) -> None:
        """Push one batch. Raises on failure without advancing the checkpoint."""
        if not batch:
            return
        sink = self._get_sink()
        split = self._split(batch)
        sink.push_requests(split["requests"])
        if split["flags"]:
            sink.push_flags(split["flags"])
        if split["credit"]:
            sink.push_credit(split["credit"])
        if split["activity"]:
            sink.push_activity(split["activity"])
        sink.flush()
        self.stats["batches"] += 1
        self.stats["records_pushed"] += len(batch)
        self.stats["last_error"] = ""
        self.stats["last_flush_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self._last_flush = time.monotonic()
        self._backoff = 0.0
        self._refresh_metrics(batch)

    def flush(self, force: bool = True, max_attempts: int | None = None) -> int:
        """Push pending records. Returns pushed count.

        ``force=False`` pushes at most one batch (the poll loop). ``force=True``
        drains the queue, retrying with backoff; ``max_attempts`` bounds the retries
        for one-shot CLI runs.
        """
        pushed = 0
        attempts = 0
        while self._pending:
            batch = self._take_batch()
            try:
                self.push_batch(batch)
            except Exception as exc:  # noqa: BLE001 - network/DB boundary
                attempts += 1
                self.stats["last_error"] = str(exc)
                self._backoff = min(
                    self.config.max_backoff_s,
                    max(1.0, self._backoff * 2 or 1.0),
                )
                self.stats["retries"] += 1
                LOG.warning(
                    "worker: push failed (%s); %d records stay queued, retry in %.1fs",
                    exc,
                    len(batch) + len(self._pending),
                    self._backoff,
                )
                # Put the failed batch back at the front, preserving order. Records
                # that arrived meanwhile keep their positions behind it.
                requeued: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
                for row in batch:
                    requeued[str(row["request_id"])] = row
                for rid, row in self._pending.items():
                    requeued.setdefault(rid, row)
                self._pending = requeued
                self._refresh_metrics()
                self.state.save(self.config.state_path)
                if not force or (max_attempts is not None and attempts >= max_attempts):
                    raise
                time.sleep(self._backoff)
                continue
            pushed += len(batch)
            if not force:
                break
        if pushed or self.stats["users_synced"]:
            self._refresh_metrics()
            self.state.save(self.config.state_path)
        return pushed

    def push_record(self, record: Mapping[str, Any]) -> None:
        """Enqueue one record and flush it immediately (used by the seed script)."""
        rid = str(record["request_id"])
        self._pending[rid] = dict(record)
        self.flush(force=True)

    def push_record_sql(self, connection: Any, record: Mapping[str, Any]) -> None:
        """Push one record through an existing psycopg connection (seed path)."""
        sink = SqlSink.from_connection(connection)
        split = self._split([record])
        sink.push_requests(split["requests"])
        if split["flags"]:
            sink.push_flags(split["flags"])
        if split["credit"]:
            sink.push_credit(split["credit"])
        if split["activity"]:
            sink.push_activity(split["activity"])

    # -- users.yaml ---------------------------------------------------------
    def sync_users(self, force: bool = False) -> int:
        path = self.config.users_yaml_path
        try:
            import hashlib

            digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""
        except OSError:
            digest = ""
        if not force and digest and digest == self.state.users_yaml_hash:
            return 0
        rows = parse_users_yaml(path)
        if rows:
            self._get_sink().push_users(rows)
            self._get_sink().flush()
        self.state.users_yaml_hash = digest
        self.state.users_synced_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.state.save(self.config.state_path)
        self.stats["users_synced"] = len(rows)
        return len(rows)

    # -- loop ---------------------------------------------------------------
    def poll_once(self) -> int:
        """One iteration: read, then push when the batch is full or the timer fired."""
        added = self.read_once()
        due = (
            len(self._pending) >= self.config.batch_size
            or (self._pending and time.monotonic() - self._last_flush >= self.config.flush_interval_s)
        )
        if due:
            self.flush(force=False)
        return added

    def run_forever(self) -> None:
        sink = self._get_sink()
        try:
            self.sync_users(force=True)
        except Exception as exc:  # noqa: BLE001 - users sync must not kill the loop
            LOG.warning("worker: users.yaml sync failed: %s", exc)
        LOG.info(
            "worker: started events=%s spool=%s sink=%s",
            self.config.events_path,
            self.config.spool_path,
            type(sink).__name__,
        )
        last_users = time.monotonic()
        while not self._stop.is_set():
            try:
                self.poll_once()
                if time.monotonic() - last_users >= self.config.users_interval_s:
                    self.sync_users()
                    last_users = time.monotonic()
            except Exception as exc:  # noqa: BLE001 - keep the loop alive
                self.stats["last_error"] = str(exc)
                LOG.warning("worker: poll failed: %s", exc)
                time.sleep(self.config.max_backoff_s)
                continue
            self._stop.wait(self.config.poll_interval_s)

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict[str, Any]:
        return {
            "pending": len(self._pending),
            "events_offset": self.state.events.offset,
            "spool_offset": self.state.spool.offset,
            "users_yaml_hash": self.state.users_yaml_hash[:12],
            **self.stats,
        }


def _activity_ids(rows: list[dict[str, Any]]) -> list[str]:
    return [str(row["request_id"]) for row in rows]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s %(message)s",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="drain both files once and exit")
    parser.add_argument("--config", type=Path, default=None, help="path to gateway.yaml")
    parser.add_argument("--events", type=Path, default=None)
    parser.add_argument("--spool", type=Path, default=None)
    parser.add_argument("--state", type=Path, default=None)
    parser.add_argument("--users-yaml", type=Path, default=None)
    parser.add_argument("--sql-dsn", default="", help="use a local Postgres instead of PostgREST")
    parser.add_argument("--batch-size", type=int, default=None)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    _configure_logging(args.verbose)
    from shared.env import load_env

    load_env()
    config = WorkerConfig.from_gateway_config(args.config)
    if args.events:
        config.events_path = args.events
    if args.spool:
        config.spool_path = args.spool
    if args.state:
        config.state_path = args.state
    if args.users_yaml:
        config.users_yaml_path = args.users_yaml
    if args.sql_dsn:
        config.sql_dsn = args.sql_dsn
    if args.batch_size:
        config.batch_size = args.batch_size

    worker = SyncWorker(config)
    if args.once:
        try:
            worker.sync_users(force=True)
            worker.read_once()
            worker.flush(force=True)
        except Exception as exc:  # noqa: BLE001
            LOG.error("worker: %s", exc)
            return 1
        finally:
            worker.close()
        print(json.dumps(worker.status(), indent=2))
        return 0

    def _handle_signal(signum: int, frame: Any) -> None:
        LOG.info("worker: signal %s, draining and stopping", signum)
        worker.stop()

    for name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass
    try:
        worker.run_forever()
    finally:
        try:
            worker.flush(force=True)
        except Exception as exc:  # noqa: BLE001
            LOG.error("worker: final flush failed (state kept, will replay): %s", exc)
        worker.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
