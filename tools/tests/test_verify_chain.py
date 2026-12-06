"""Tests for tools/verify_chain.py: local chain plus cloud hash comparison."""

from __future__ import annotations

import json
from pathlib import Path

from shared.audit_chain import ChainWriter, stamp_record, GENESIS_HASH
from tools.verify_chain import compare_hashes, load_records, render_text, verify


def record(rid: str, **overrides: object) -> dict:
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
        "signals": [],
        "verdict": "ALLOW",
        "action": "forward",
        "latency_ms": 10.0,
        "reason": "clean",
        "bad_credit": 0.0,
        "bad_credit_delta": 0.0,
        "excerpt": None,
        "synthetic_text": None,
    }
    base.update(overrides)
    return base


def write_chain(path: Path, count: int = 3) -> list[dict]:
    writer = ChainWriter(path)
    return [writer.append(record(f"req-{index}")) for index in range(count)]


def test_verify_local_only_reports_not_checked(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    write_chain(path)
    report = verify(path)
    assert report.ok
    assert report.chain.total == 3
    assert report.checked_cloud is False
    text = render_text(report)
    assert "not checked" in text
    assert "RESULT: PASS" in text


def test_verify_missing_file_passes_empty(tmp_path: Path) -> None:
    report = verify(tmp_path / "missing.jsonl")
    assert report.ok
    assert report.chain.total == 0


def test_verify_detects_broken_chain(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    rows = write_chain(path, 3)
    rows[1]["reason"] = "tampered"
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    report = verify(path)
    assert not report.ok
    assert report.chain.issues
    assert "RESULT: FAIL" in render_text(report)


def test_compare_hashes_reports_all_three_kinds() -> None:
    local = {"a": "1" * 64, "b": "2" * 64, "c": "3" * 64}
    remote = {"a": "1" * 64, "b": "9" * 64, "d": "4" * 64}
    compared, mismatches = compare_hashes(local, remote)
    assert compared == 2
    kinds = {mismatch.kind for mismatch in mismatches}
    assert kinds == {"hash_mismatch", "missing_remote", "missing_local"}


def test_compare_hashes_truncates_long_lists() -> None:
    local = {f"r{i}": "a" * 64 for i in range(150)}
    compared, mismatches = compare_hashes(local, {}, limit_report=10)
    assert compared == 0
    assert len(mismatches) == 11
    assert mismatches[-1].kind == "truncated"


def test_verify_against_fake_rest_server(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "events.jsonl"
    rows = write_chain(path, 2)
    import tools.verify_chain as module

    def fake_rest(url: str, key: str, request_ids):
        return {row["request_id"]: row["audit_hash"] for row in rows}

    monkeypatch.setattr(module, "fetch_remote_hashes_rest", fake_rest)
    report = verify(path, supabase_url="https://demo.supabase.co", service_key="svc")
    assert report.checked_cloud
    assert report.compared == 2
    assert report.mismatches == []
    assert report.ok


def test_verify_reports_cloud_error_without_failing_chain(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "events.jsonl"
    write_chain(path, 2)
    import tools.verify_chain as module

    def boom(url: str, key: str, request_ids):
        raise RuntimeError("network down")

    monkeypatch.setattr(module, "fetch_remote_hashes_rest", boom)
    report = verify(path, supabase_url="https://demo.supabase.co", service_key="svc")
    assert report.chain.ok
    assert not report.ok
    assert "network down" in report.cloud_error
    assert "cloud copy: ERROR" in render_text(report)


def test_load_records_skips_blank_and_bad_lines(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text('{"request_id": "a"}\n\nnot json\n{"request_id": "b"}\n', encoding="utf-8")
    assert [row["request_id"] for row in load_records(path)] == ["a", "b"]


def test_verify_rotated_segments_and_cloud_comparison(tmp_path: Path, monkeypatch) -> None:
    from gateway.audit import AuditLogger
    import tools.verify_chain as module

    events_path = tmp_path / "events.jsonl"
    manifest_path = tmp_path / "chain_manifest.json"
    audit = AuditLogger(
        events_path=events_path,
        spool_path=tmp_path / "spool.jsonl",
        users_path=tmp_path / "users.yaml",
        manifest_path=manifest_path,
        rotate_max_records=2,
        print_terminal=False,
    )
    all_rows = []
    try:
        for i in range(5):
            all_rows.append(
                audit.log_request(
                    request_id=f"rot-{i}",
                    ts="2026-12-05T12:00:00Z",
                    client_ip="10.0.0.5",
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
                    signals=[],
                    verdict="ALLOW",
                    action="forward",
                    latency_ms=5.0,
                    reason="clean",
                    bad_credit=0.0,
                    bad_credit_delta=0.0,
                )
            )
    finally:
        audit.close()

    monkeypatch.setattr(
        module,
        "fetch_remote_hashes_rest",
        lambda url, key, rids: {r["request_id"]: r["audit_hash"] for r in all_rows},
    )
    report = verify(
        events_path,
        manifest_path=manifest_path,
        supabase_url="https://demo.supabase.co",
        service_key="svc",
    )
    assert report.ok, [issue.detail for issue in report.chain.issues]
    assert report.chain.total == 5
    assert report.compared == 5
    assert report.mismatches == []
