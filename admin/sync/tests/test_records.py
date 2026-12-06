"""Tests for the record -> Supabase row mapping."""

from __future__ import annotations

from admin.sync.records import (
    CONTENT_COLUMNS,
    REQUEST_COLUMNS,
    activity_row,
    credit_row,
    flag_row,
    merge_activity,
    request_row,
)


def base(**overrides: object) -> dict:
    record = {
        "request_id": "req-1",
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
        "latency_ms": 10.0,
        "reason": "No prompt injection indicators detected",
        "bad_credit": 0.0,
        "bad_credit_delta": 0.0,
        "excerpt": None,
        "synthetic_text": None,
        "prev_hash": "0" * 64,
        "audit_hash": "f" * 64,
    }
    record.update(overrides)
    return record


def test_request_row_covers_every_column() -> None:
    row = request_row(
        base(
            flags=["classifier_unstable", "short_input_gated"],
            degraded=True,
            partially_scanned=True,
            tier1_detail={"segments": [{"segment": "prompt"}], "stable": False, "variants": []},
        )
    )
    assert set(row) == set(REQUEST_COLUMNS)
    assert row["request_id"] == "req-1"
    assert row["flags"] == ["classifier_unstable", "short_input_gated"]
    assert row["degraded"] is True
    assert row["partially_scanned"] is True
    assert row["tier1_detail"]["stable"] is False


def test_allowed_row_drops_content_even_if_producer_leaks_it() -> None:
    row = request_row(base(excerpt="secret", synthetic_text="secret"))
    for column in CONTENT_COLUMNS:
        assert row[column] is None


def test_flagged_row_keeps_content() -> None:
    row = request_row(base(verdict="BLOCK", excerpt="bad text", synthetic_text="flagged reply"))
    assert row["excerpt"] == "bad text"
    assert row["synthetic_text"] == "flagged reply"


def test_missing_optional_fields_get_safe_defaults() -> None:
    partial = base()
    for key in ("tier0", "signals", "reason", "score", "trust", "bad_credit", "bad_credit_delta"):
        partial.pop(key)
    row = request_row(partial)
    assert row["tier0"] == {"hit": False, "rules": []}
    assert row["signals"] == []
    assert row["reason"] == ""
    assert row["score"] == 0.0


def test_request_row_requires_id_and_verdict() -> None:
    bad = base()
    del bad["verdict"]
    import pytest

    with pytest.raises(ValueError):
        request_row(bad)


def test_flag_row_only_for_flagged_or_blocked() -> None:
    assert flag_row(base()) is None
    assert flag_row(base(verdict="FLAG"))["verdict"] == "FLAG"
    assert flag_row(base(verdict="BLOCK"))["verdict"] == "BLOCK"


def test_credit_row_only_when_delta_nonzero() -> None:
    assert credit_row(base()) is None
    row = credit_row(base(verdict="BLOCK", bad_credit=3.0, bad_credit_delta=1.0, reason="r"))
    assert row is not None
    assert row["delta"] == 1.0
    assert row["total_after"] == 3.0
    assert row["severity"] == "block"
    assert credit_row(base(verdict="FLAG", bad_credit=0.5, bad_credit_delta=0.5))["severity"] == "flag"


def test_activity_row_fields() -> None:
    row = activity_row(base())
    assert row == {
        "ip": "10.0.0.10",
        "user": "analyst",
        "last_seen": "2026-12-03T13:00:00.000Z",
        "last_host": "chatgpt.com",
        "last_site": "chatgpt",
        "last_verdict": "ALLOW",
        "request_count": 1,
    }


def test_merge_activity_sums_counts_and_keeps_latest() -> None:
    rows = [
        activity_row(base(ts="2026-12-03T13:00:00.000Z")),
        activity_row(base(ts="2026-12-03T13:05:00.000Z", host="claude.ai", verdict="BLOCK")),
        activity_row(base(ts="2026-12-03T13:01:00.000Z", client_ip="10.0.0.11", user="intern")),
    ]
    merged = merge_activity(rows)
    assert set(merged) == {"10.0.0.10", "10.0.0.11"}
    assert merged["10.0.0.10"]["request_count"] == 2
    assert merged["10.0.0.10"]["last_host"] == "claude.ai"
    assert merged["10.0.0.10"]["last_verdict"] == "BLOCK"
    assert merged["10.0.0.11"]["request_count"] == 1
