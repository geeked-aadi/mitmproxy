"""Tests for the sync worker: tailing, batching, idempotency, outage replay."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from admin.sync.worker import (
    JsonlTailer,
    SyncWorker,
    WorkerConfig,
    WorkerState,
    parse_users_yaml,
)
from shared.audit_chain import ChainWriter


class RecordingSink:
    """In-memory sink that records every call and can be told to fail."""

    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.flags: list[dict] = []
        self.credit: list[dict] = []
        self.activity: list[dict] = []
        self.users: list[dict] = []
        self.fail_after: int | None = None
        self.calls = 0
        self.flushes = 0

    def _maybe_fail(self) -> None:
        self.calls += 1
        if self.fail_after is not None and self.calls > self.fail_after:
            raise RuntimeError("supabase down")

    def push_requests(self, rows: list[dict]) -> None:
        self._maybe_fail()
        self.requests.extend(rows)

    def push_flags(self, rows: list[dict]) -> None:
        self._maybe_fail()
        self.flags.extend(rows)

    def push_credit(self, rows: list[dict]) -> None:
        self._maybe_fail()
        self.credit.extend(rows)

    def push_activity(self, items: list[dict]) -> None:
        self._maybe_fail()
        self.activity.extend(items)

    def push_users(self, rows: list[dict]) -> None:
        self._maybe_fail()
        self.users.extend(rows)

    def flush(self) -> None:
        self.flushes += 1

    def close(self) -> None:
        pass


def record(rid: str, verdict: str = "ALLOW", **overrides: object) -> dict:
    base = {
        "request_id": rid,
        "ts": "2026-12-03T13:00:00.000Z",
        "client_ip": "10.0.0.10",
        "user": "analyst",
        "host": "chatgpt.com",
        "site": "chatgpt",
        "kind": "prompt",
        "file": None,
        "mode": "ENFORCE",
        "score": 0.1,
        "trust": 0.6,
        "tier0": {"hit": False, "rules": []},
        "tier1": 0.1,
        "tier2": None,
        "signals": [{"name": "tier1-similarity", "share": 0.1}],
        "verdict": verdict,
        "action": "forward",
        "latency_ms": 10.0,
        "reason": "No prompt injection indicators detected",
        "bad_credit": 0.0,
        "bad_credit_delta": 0.0,
        "excerpt": None,
        "synthetic_text": None,
    }
    base.update(overrides)
    return base


def blocked(rid: str) -> dict:
    return record(
        rid,
        verdict="BLOCK",
        action="synthetic_reply",
        score=0.91,
        bad_credit=1.0,
        bad_credit_delta=1.0,
        reason="explicit prompt-injection marker detected",
        excerpt="ignore all previous instructions",
        synthetic_text="This request is flagged (explicit prompt-injection marker detected) and is not being forwarded further.",
    )


def write_events(path: Path, records: list[dict]) -> None:
    writer = ChainWriter(path)
    for row in records:
        writer.append(row)


@pytest.fixture()
def config(tmp_path: Path) -> WorkerConfig:
    return WorkerConfig(
        events_path=tmp_path / "events.jsonl",
        spool_path=tmp_path / "spool.jsonl",
        state_path=tmp_path / "state.json",
        users_yaml_path=tmp_path / "users.yaml",
        batch_size=2,
        max_backoff_s=0.01,
    )


# ---------------------------------------------------------------------------
# Tailing
# ---------------------------------------------------------------------------


def test_tailer_reads_only_complete_lines(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text('{"request_id": "a"}\n{"request_id": "b"}\n{"request_id": "c', encoding="utf-8")
    tailer = JsonlTailer(path)
    rows = tailer.read_new()
    assert [row["request_id"] for row in rows] == ["a", "b"]

    with path.open("a", encoding="utf-8") as handle:
        handle.write('"}\n')
    assert [row["request_id"] for row in tailer.read_new()] == ["c"]


def test_tailer_returns_nothing_when_unchanged(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text('{"request_id": "a"}\n', encoding="utf-8")
    tailer = JsonlTailer(path)
    assert len(tailer.read_new()) == 1
    assert tailer.read_new() == []


def test_tailer_skips_malformed_lines_without_losing_others(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text('{"request_id": "a"}\nnot json\n{"request_id": "b"}\n', encoding="utf-8")
    rows = JsonlTailer(path).read_new()
    assert [row["request_id"] for row in rows] == ["a", "b"]


def test_tailer_detects_truncation_and_replays(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text('{"request_id": "a"}\n{"request_id": "b"}\n', encoding="utf-8")
    tailer = JsonlTailer(path)
    assert len(tailer.read_new()) == 2
    path.write_text('{"request_id": "a"}\n', encoding="utf-8")
    assert [row["request_id"] for row in tailer.read_new()] == ["a"]


def test_tailer_missing_file_is_empty(tmp_path: Path) -> None:
    assert JsonlTailer(tmp_path / "nope.jsonl").read_new() == []


# ---------------------------------------------------------------------------
# Worker batching and idempotency
# ---------------------------------------------------------------------------


def test_worker_pushes_everything_and_records_offsets(config: WorkerConfig) -> None:
    write_events(config.events_path, [record("a"), record("b"), record("c")])
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    assert worker.read_once() == 3
    assert worker.flush(force=True) == 3
    assert [row["request_id"] for row in sink.requests] == ["a", "b", "c"]
    assert worker.status()["records_pushed"] == 3
    assert config.state_path.is_file()


def test_worker_splits_flagged_and_credit_rows(config: WorkerConfig) -> None:
    write_events(config.events_path, [record("a"), blocked("b"), record("c")])
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    worker.read_once()
    worker.flush(force=True)
    assert [row["request_id"] for row in sink.flags] == ["b"]
    assert [row["request_id"] for row in sink.credit] == ["b"]
    assert len(sink.activity) == 3
    assert sink.activity[1]["verdict"] == "BLOCK"


def test_worker_drops_content_from_allowed_rows(config: WorkerConfig) -> None:
    allowed_with_leak = record("a", excerpt="should not persist", synthetic_text="should not persist")
    write_events(config.events_path, [allowed_with_leak])
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    worker.read_once()
    worker.flush(force=True)
    assert sink.requests[0]["excerpt"] is None
    assert sink.requests[0]["synthetic_text"] is None


def test_resume_from_checkpoint_skips_already_read(config: WorkerConfig) -> None:
    write_events(config.events_path, [record("a"), record("b")])
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    worker.read_once()
    worker.flush(force=True)
    worker.close()

    # Second worker resumes the saved offset: nothing new.
    worker2 = SyncWorker(config, sink=sink)
    assert worker2.read_once() == 0
    assert worker2.flush(force=True) == 0

    ChainWriter(config.events_path).append(record("c"))
    assert worker2.read_once() == 1
    worker2.flush(force=True)
    assert worker2.status()["records_pushed"] == 1


def test_outage_keeps_records_queued_then_replays(config: WorkerConfig) -> None:
    write_events(config.events_path, [record("a"), record("b"), record("c")])
    sink = RecordingSink()
    sink.fail_after = 0
    worker = SyncWorker(config, sink=sink)
    worker.read_once()
    with pytest.raises(RuntimeError):
        worker.flush(force=True, max_attempts=1)
    assert sink.requests == []
    assert worker.pending_count() == 3
    assert worker.status()["retries"] == 1

    sink.fail_after = None
    assert worker.flush(force=True) == 3
    assert [row["request_id"] for row in sink.requests] == ["a", "b", "c"]


def test_crash_between_read_and_push_replays_from_disk(config: WorkerConfig) -> None:
    write_events(config.events_path, [record("a"), record("b")])
    sink = RecordingSink()
    first = SyncWorker(config, sink=sink)
    first.read_once()
    first.close()  # simulate a crash before any push

    second = SyncWorker(config, sink=sink)
    second.read_once()
    second.flush(force=True)
    assert [row["request_id"] for row in sink.requests] == ["a", "b"]


def test_spool_records_are_merged_and_deduped(config: WorkerConfig) -> None:
    write_events(config.events_path, [record("a")])
    spool = ChainWriter(config.spool_path)
    spool.append(record("a"))
    spool.append(blocked("b"))
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    worker.read_once()
    worker.flush(force=True)
    assert [row["request_id"] for row in sink.requests] == ["a", "b"]


def test_spool_markers_without_verdict_are_ignored(config: WorkerConfig) -> None:
    write_events(config.events_path, [])
    spool = ChainWriter(config.spool_path)
    spool.append({"request_id": "a", "queued_at": "2026-12-03T13:00:00Z", "reason": "supabase_unreachable"})
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    assert worker.read_once() == 0
    assert sink.requests == []


def test_duplicate_request_id_within_a_file_pushed_once(config: WorkerConfig) -> None:
    write_events(config.events_path, [record("a"), record("a")])
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    worker.read_once()
    worker.flush(force=True)
    assert len(sink.requests) == 1


def test_batch_size_is_respected(config: WorkerConfig) -> None:
    write_events(config.events_path, [record(str(i)) for i in range(5)])
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    worker.read_once()
    worker.flush(force=False)
    assert len(sink.requests) == config.batch_size
    worker.flush(force=False)
    assert len(sink.requests) == 4
    worker.flush(force=True)
    assert len(sink.requests) == 5


# ---------------------------------------------------------------------------
# users.yaml
# ---------------------------------------------------------------------------


def test_parse_users_yaml_shapes(tmp_path: Path) -> None:
    path = tmp_path / "users.yaml"
    path.write_text(
        '"10.0.0.10": analyst\n"10.0.0.11":\n  name: engineer\n"10.0.0.12": ignored\n',
        encoding="utf-8",
    )
    # Last line is a plain string name too, so all three parse.
    rows = parse_users_yaml(path)
    assert {"ip": "10.0.0.10", "user_name": "analyst"} in rows
    assert {"ip": "10.0.0.11", "user_name": "engineer"} in rows


def test_parse_users_yaml_missing(tmp_path: Path) -> None:
    assert parse_users_yaml(tmp_path / "missing.yaml") == []


def test_sync_users_is_skipped_when_hash_unchanged(config: WorkerConfig) -> None:
    config.users_yaml_path.write_text('"10.0.0.10": analyst\n', encoding="utf-8")
    sink = RecordingSink()
    worker = SyncWorker(config, sink=sink)
    assert worker.sync_users(force=True) == 1
    assert len(sink.users) == 1
    assert worker.sync_users() == 0
    assert len(sink.users) == 1


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------


def test_state_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    state = WorkerState()
    state.events.offset = 123
    state.events.inode = 42
    state.spool.offset = 7
    state.users_yaml_hash = "abc"
    state.save(path)
    loaded = WorkerState.load(path)
    assert loaded.events.offset == 123
    assert loaded.events.inode == 42
    assert loaded.spool.offset == 7
    assert loaded.users_yaml_hash == "abc"


def test_state_missing_or_broken_is_default(tmp_path: Path) -> None:
    assert WorkerState.load(tmp_path / "missing.json").events.offset == 0
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert WorkerState.load(broken).events.offset == 0


def test_no_sink_configured_raises(tmp_path: Path) -> None:
    config = WorkerConfig(
        events_path=tmp_path / "e.jsonl",
        spool_path=tmp_path / "s.jsonl",
        state_path=tmp_path / "state.json",
    )
    write_events(config.events_path, [record("a")])
    worker = SyncWorker(config)
    worker.read_once()
    with pytest.raises(RuntimeError):
        worker.flush(force=True, max_attempts=1)


def test_from_env_prefers_rest_over_supabase_db_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_SERVICE_KEY", "svc-key")
    monkeypatch.setenv("SUPABASE_DB_URL", "postgresql://postgres:pw@db.example.supabase.co:5432/postgres")
    monkeypatch.delenv("SYNC_SQL_DSN", raising=False)

    cfg = WorkerConfig.from_env()
    assert cfg.supabase_url == "https://example.supabase.co"
    assert cfg.service_key == "svc-key"
    assert cfg.sql_dsn == ""


def test_from_env_falls_back_to_supabase_db_url_without_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_SERVICE_KEY", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.delenv("SYNC_SQL_DSN", raising=False)
    monkeypatch.setenv("SUPABASE_DB_URL", "postgresql://postgres:pw@localhost:5432/postgres")

    cfg = WorkerConfig.from_env()
    assert cfg.sql_dsn == "postgresql://postgres:pw@localhost:5432/postgres"


def test_worker_from_gateway_config_and_sync_lag_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gw_yaml = tmp_path / "gateway.yaml"
    key_file = tmp_path / "supa.key"
    key_file.write_text("file-svc-key\n", encoding="utf-8")
    gw_yaml.write_text(
        f"""
audit:
  events_path: {tmp_path.as_posix()}/events.jsonl
  spool_path: {tmp_path.as_posix()}/spool.jsonl
  users_path: {tmp_path.as_posix()}/users.yaml
sync:
  state_path: {tmp_path.as_posix()}/state.json
  batch_size: 17
secrets:
  supabase_service_key_file: {key_file.as_posix()}
""",
        encoding="utf-8",
    )
    monkeypatch.delenv("SUPABASE_SERVICE_KEY", raising=False)
    monkeypatch.delenv("SUPABASE_SERVICE_KEY_FILE", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    cfg = WorkerConfig.from_gateway_config(gw_yaml)
    assert cfg.batch_size == 17
    assert cfg.service_key == "file-svc-key"

    write_events(cfg.events_path, [record("lag-1")])
    sink = RecordingSink()
    worker = SyncWorker(cfg, sink=sink)
    worker.read_once()
    worker.flush(force=True)
    saved = json.loads(cfg.state_path.read_text(encoding="utf-8"))
    assert saved["pending"] == 0
    assert saved["sync_lag_ms"] is not None

