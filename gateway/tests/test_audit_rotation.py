"""Tests for the Server Edition audit writer: rotation, manifest, fsync, spool, verify."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gateway.audit import (
    AuditLogger,
    AuditWriteError,
    ChainManifest,
    verify_audit_dir,
)


def _log(audit: AuditLogger, rid: str, *, verdict: str = "ALLOW", **extra: object) -> dict:
    return audit.log_request(
        request_id=rid,
        ts="2026-12-05T12:00:00Z",
        client_ip="10.0.0.7",
        host="chatgpt.com",
        site="chatgpt",
        kind="prompt",
        file_meta=None,
        mode="ENFORCE",
        score=0.1,
        trust=0.6,
        tier0={"hit": False, "rules": []},
        tier1=0.1,
        tier2=None,
        signals=[{"name": "tier1-similarity", "share": 0.1}],
        verdict=verdict,
        action="forward",
        latency_ms=5.0,
        reason="no indicators",
        bad_credit=0.0,
        bad_credit_delta=0.0,
        **({"raw_excerpt": "hello"} if verdict != "ALLOW" else {}),
        **extra,
    )


def _make(tmp_path: Path, **kwargs: object) -> AuditLogger:
    return AuditLogger(
        events_path=tmp_path / "events.jsonl",
        spool_path=tmp_path / "spool.jsonl",
        users_path=tmp_path / "users.yaml",
        manifest_path=tmp_path / "manifest.json",
        print_terminal=False,
        **kwargs,
    )


def test_chain_is_continuous_and_verifiable(tmp_path: Path) -> None:
    audit = _make(tmp_path)
    try:
        for i in range(5):
            _log(audit, f"req-{i}")
    finally:
        audit.close()
    report = verify_audit_dir(tmp_path / "events.jsonl", tmp_path / "manifest.json")
    assert report.ok
    assert report.total == 5
    assert report.verified == 5
    assert [rid for rid in report.request_ids] == [f"req-{i}" for i in range(5)]


def test_rotation_keeps_chain_and_manifest(tmp_path: Path) -> None:
    audit = _make(tmp_path, rotate_max_records=3)
    try:
        for i in range(8):
            _log(audit, f"req-{i}")
    finally:
        audit.close()

    segments = sorted(p.name for p in tmp_path.glob("events.*.jsonl"))
    assert len(segments) == 2, segments

    manifest = ChainManifest.load(tmp_path / "manifest.json")
    assert [s.name for s in manifest.segments] == sorted(manifest.segment_names)
    assert manifest.total_records == 6
    assert all(s.records == 3 for s in manifest.segments)
    assert manifest.head_hash != ""

    report = verify_audit_dir(tmp_path / "events.jsonl", tmp_path / "manifest.json")
    assert report.ok, [issue.detail for issue in report.issues]
    assert report.total == 8


def test_chain_continues_across_restart_after_rotation(tmp_path: Path) -> None:
    first = _make(tmp_path, rotate_max_records=2)
    for i in range(4):
        _log(first, f"a-{i}")
    first.close()

    second = _make(tmp_path, rotate_max_records=2)
    for i in range(2):
        _log(second, f"b-{i}")
    second.close()

    report = verify_audit_dir(tmp_path / "events.jsonl", tmp_path / "manifest.json")
    assert report.ok, [issue.detail for issue in report.issues]
    assert report.total == 6


def test_tampered_record_is_detected(tmp_path: Path) -> None:
    audit = _make(tmp_path)
    for i in range(3):
        _log(audit, f"req-{i}")
    audit.close()

    events = tmp_path / "events.jsonl"
    lines = events.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["verdict"] = "BLOCK"
    lines[1] = json.dumps(record)
    events.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = verify_audit_dir(events, tmp_path / "manifest.json")
    assert not report.ok
    kinds = {issue.kind for issue in report.issues}
    assert "hash_mismatch" in kinds


def test_missing_segment_is_reported(tmp_path: Path) -> None:
    audit = _make(tmp_path, rotate_max_records=2)
    for i in range(4):
        _log(audit, f"req-{i}")
    audit.close()

    segment = next(tmp_path.glob("events.*.jsonl"))
    segment.unlink()
    report = verify_audit_dir(tmp_path / "events.jsonl", tmp_path / "manifest.json")
    assert not report.ok
    assert any(issue.kind == "missing_segment" for issue in report.issues)


def test_fsync_policies_are_honoured(tmp_path: Path) -> None:
    always = _make(tmp_path / "always", fsync="always")
    for i in range(3):
        _log(always, f"a-{i}")
    always.close()
    assert always.stats()["fsync"] == "always"
    assert verify_audit_dir(tmp_path / "always" / "events.jsonl", tmp_path / "always" / "manifest.json").ok

    never = _make(tmp_path / "never", fsync="never")
    for i in range(3):
        _log(never, f"n-{i}")
    never.close()
    assert never.stats()["fsync"] == "never"
    assert verify_audit_dir(tmp_path / "never" / "events.jsonl", tmp_path / "never" / "manifest.json").ok


def test_append_failure_spools_and_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    audit = _make(tmp_path)
    try:
        audit._writer.close()
        # Point the writer at a closed handle to force an OSError on append.
        with pytest.raises(AuditWriteError):
            _log(audit, "spooled-1")
    finally:
        audit.close()

    spool = (tmp_path / "spool.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(spool) == 1
    assert json.loads(spool[0])["request_id"] == "spooled-1"
    assert audit.stats()["spooled"] == 1


def test_async_writer_flush_is_a_barrier(tmp_path: Path) -> None:
    audit = _make(tmp_path, async_write=True, queue_max=100)
    try:
        for i in range(10):
            _log(audit, f"async-{i}")
        audit.flush()
        lines = (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(lines) == 10
    finally:
        audit.close()

    report = verify_audit_dir(tmp_path / "events.jsonl", tmp_path / "manifest.json")
    assert report.ok


def test_server_edition_fields_persist(tmp_path: Path) -> None:
    audit = _make(tmp_path)
    try:
        _log(
            audit,
            "req-flags",
            verdict="FLAG",
            flags=["classifier_unstable", "short_input_gated"],
            degraded=True,
            partially_scanned=True,
            tier1_detail={"segments": [{"segment": "prompt"}], "stable": False, "variants": []},
        )
    finally:
        audit.close()

    record = json.loads((tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert record["flags"] == ["classifier_unstable", "short_input_gated"]
    assert record["degraded"] is True
    assert record["partially_scanned"] is True
    assert record["tier1_detail"]["stable"] is False


def test_allowed_record_stores_no_content(tmp_path: Path) -> None:
    audit = _make(tmp_path)
    try:
        _log(audit, "req-allow", raw_excerpt="secret prompt text")
    finally:
        audit.close()
    record = json.loads((tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert record["excerpt"] is None
    assert record["synthetic_text"] is None