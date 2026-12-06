"""Tests for the audit hash chain used by the generator, worker and verifier."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from shared.audit_chain import (
    GENESIS_HASH,
    ChainError,
    ChainWriter,
    canonical_json,
    compute_audit_hash,
    stamp_record,
    verify_file,
    verify_lines,
    verify_records,
)


def record(rid: str = "req-1", **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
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
        "verdict": "ALLOW",
        "action": "forward",
        "latency_ms": 12.0,
        "reason": "No prompt injection indicators detected",
        "bad_credit": 0.0,
        "bad_credit_delta": 0.0,
        "excerpt": None,
        "synthetic_text": None,
    }
    base.update(overrides)
    return base


def test_canonical_json_is_order_and_whitespace_independent() -> None:
    a = {"b": 1, "a": [1, 2], "c": {"z": None}}
    b = {"c": {"z": None}, "a": [1, 2], "b": 1}
    assert canonical_json(a) == canonical_json(b)
    assert canonical_json(a) == '{"a":[1,2],"b":1,"c":{"z":null}}'


def test_canonical_json_drops_audit_hash() -> None:
    with_hash = {"a": 1, "audit_hash": "f" * 64}
    assert "audit_hash" not in canonical_json(with_hash)


def test_compute_audit_hash_is_deterministic_and_sensitive() -> None:
    rec = record()
    first = compute_audit_hash(GENESIS_HASH, rec)
    assert first == compute_audit_hash(GENESIS_HASH, rec)
    assert first != compute_audit_hash("1" * 64, rec)
    assert first != compute_audit_hash(GENESIS_HASH, {**rec, "score": 0.2})
    assert len(first) == 64 and int(first, 16) >= 0


def test_compute_audit_hash_rejects_bad_prev() -> None:
    with pytest.raises(ChainError):
        compute_audit_hash("short", record())


def test_stamp_and_verify_roundtrip() -> None:
    prev = GENESIS_HASH
    rows = []
    for index in range(3):
        stamped = stamp_record(prev, record(f"req-{index}"))
        prev = stamped["audit_hash"]
        rows.append(stamped)
    report = verify_records(rows)
    assert report.ok
    assert report.total == report.verified == 3
    assert report.first_hash == rows[0]["audit_hash"]
    assert report.last_hash == rows[-1]["audit_hash"]
    assert report.request_ids == ["req-0", "req-1", "req-2"]


def test_tampered_field_breaks_chain() -> None:
    prev = GENESIS_HASH
    rows = []
    for index in range(3):
        stamped = stamp_record(prev, record(f"req-{index}"))
        prev = stamped["audit_hash"]
        rows.append(stamped)
    rows[1]["reason"] = "tampered"
    report = verify_records(rows)
    assert not report.ok
    # The tamper is localised: row 2 fails, rows 1 and 3 still verify because the
    # stored hashes are unchanged.
    assert report.verified == 2
    assert [issue.line for issue in report.issues] == [2]
    assert report.issues[0].kind == "chain_error"
    assert "audit_hash mismatch" in report.issues[0].detail


def test_missing_prev_hash_reported() -> None:
    stamped = stamp_record(GENESIS_HASH, record())
    del stamped["prev_hash"]
    report = verify_records([stamped])
    assert not report.ok
    assert "missing prev_hash" in report.issues[0].detail


def test_chain_not_starting_at_genesis_is_flagged() -> None:
    stamped = stamp_record("2" * 64, record())
    report = verify_records([stamped])
    assert not report.ok
    assert "prev_hash mismatch" in report.issues[0].detail


def test_verify_lines_reports_json_line_numbers_and_skips_blank_lines() -> None:
    first = stamp_record(GENESIS_HASH, record("req-1"))
    lines = [
        json.dumps(first) + "\n",
        "\n",
        "{not json}\n",
        json.dumps(stamp_record(first["audit_hash"], record("req-2"))) + "\n",
    ]
    report = verify_lines(lines)
    assert report.total == 3
    assert report.verified == 2
    assert [issue.line for issue in report.issues] == [3]
    assert report.issues[0].kind == "invalid_json"


def test_verify_lines_tolerates_pretty_printed_record() -> None:
    stamped = stamp_record(GENESIS_HASH, record())
    report = verify_lines([json.dumps(stamped, indent=2)])
    assert report.ok


def test_duplicate_request_ids_reported_but_not_fatal() -> None:
    prev = GENESIS_HASH
    rows = []
    for _ in range(2):
        stamped = stamp_record(prev, record("req-same"))
        prev = stamped["audit_hash"]
        rows.append(stamped)
    report = verify_records(rows)
    assert report.ok
    assert report.duplicate_request_ids == ["req-same"]


def test_chain_writer_appends_and_resumes(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    writer = ChainWriter(path)
    assert writer.prev_hash == GENESIS_HASH
    writer.append(record("req-1"))
    writer.append(record("req-2"))

    resumed = ChainWriter(path)
    assert resumed.prev_hash == writer.prev_hash
    resumed.append(record("req-3"))

    report = verify_file(path)
    assert report.ok and report.total == 3


def test_chain_writer_ignores_trailing_partial_line(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    writer = ChainWriter(path)
    writer.append(record("req-1"))
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"request_id": "partial"')
    resumed = ChainWriter(path)
    assert resumed.prev_hash == writer.prev_hash


def test_verify_file_missing_is_empty_chain(tmp_path: Path) -> None:
    report = verify_file(tmp_path / "nope.jsonl")
    assert report.ok
    assert report.total == 0
    assert report.last_hash is None


def test_non_serialisable_record_raises() -> None:
    with pytest.raises(ChainError):
        compute_audit_hash(GENESIS_HASH, {"request_id": "x", "bad": {1, 2}})


def test_hash_identical_regardless_of_platform_newline_translation(tmp_path: Path) -> None:
    r1 = stamp_record(GENESIS_HASH, record("req-lf"))
    r2 = stamp_record(r1["audit_hash"], record("req-crlf", reason="line1\nline2"))

    lf_path = tmp_path / "events_lf.jsonl"
    crlf_path = tmp_path / "events_crlf.jsonl"
    payload = "\n".join(json.dumps(r, ensure_ascii=False) for r in (r1, r2)) + "\n"
    lf_path.write_bytes(payload.encode("utf-8"))
    crlf_path.write_bytes(payload.replace("\n", "\r\n").encode("utf-8"))

    rep_lf = verify_file(lf_path)
    rep_crlf = verify_file(crlf_path)
    assert rep_lf.ok and rep_crlf.ok
    assert rep_lf.first_hash == rep_crlf.first_hash
    assert rep_lf.last_hash == rep_crlf.last_hash
