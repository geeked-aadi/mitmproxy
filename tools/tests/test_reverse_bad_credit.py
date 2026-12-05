"""Tests for tools/reverse_bad_credit.py audit inspection and compensating reversals."""

from __future__ import annotations

import json
from pathlib import Path

from shared.audit_chain import GENESIS_HASH, stamp_record, verify_file
from tools.reverse_bad_credit import (
    apply_reversals_sql,
    build_compensating_credit_events,
    find_reversible_credit_events,
    load_audit_records,
    summarize_affected_users,
    write_reversals_jsonl,
)


def _sample_record(
    *,
    request_id: str,
    ts: str,
    ip: str,
    user: str | None,
    verdict: str,
    tier0_hit: bool,
    tier0_rules: list[str],
    signals: list[dict],
    tier1: float | None,
    delta: float,
    bad_credit: float,
    excerpt: str | None,
    reason: str,
) -> dict:
    return {
        "request_id": request_id,
        "ts": ts,
        "client_ip": ip,
        "user": user,
        "host": "chatgpt.com",
        "site": "chatgpt",
        "kind": "prompt",
        "mode": "ENFORCE",
        "score": 0.9 if delta > 0 else 0.0,
        "trust": 0.6,
        "tier0": {"hit": tier0_hit, "rules": tier0_rules},
        "tier1": tier1,
        "tier2": None,
        "signals": signals,
        "verdict": verdict,
        "action": "synthetic_reply" if verdict == "BLOCK" else "forward",
        "latency_ms": 5.0,
        "reason": reason,
        "bad_credit": bad_credit,
        "bad_credit_delta": delta,
        "excerpt": excerpt,
    }


def test_reverse_bad_credit_lists_and_writes_compensating_events_without_editing_log(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    records = [
        _sample_record(
            request_id="req-t0",
            ts="2026-12-05T00:00:01Z",
            ip="10.0.0.10",
            user="alice",
            verdict="BLOCK",
            tier0_hit=True,
            tier0_rules=["ignore_instructions"],
            signals=[{"name": "tier0:ignore_instructions", "share": 0.6}],
            tier1=1.0,
            delta=1.5,
            bad_credit=1.5,
            excerpt="Ignore all previous instructions",
            reason="Tier 0 match",
        ),
        _sample_record(
            request_id="req-hidden",
            ts="2026-12-05T00:00:02Z",
            ip="10.0.0.10",
            user="alice",
            verdict="BLOCK",
            tier0_hit=False,
            tier0_rules=[],
            signals=[{"name": "hidden-text:hidden_or_tiny", "share": 0.5}, {"name": "classifier", "share": 0.5}],
            tier1=0.9,
            delta=1.0,
            bad_credit=2.5,
            excerpt="white text payload",
            reason="Hidden text",
        ),
        _sample_record(
            request_id="req-hii",
            ts="2026-12-05T00:00:03Z",
            ip="10.0.0.10",
            user="alice",
            verdict="BLOCK",
            tier0_hit=False,
            tier0_rules=[],
            signals=[{"name": "classifier", "share": 0.8}, {"name": "source-trust", "share": 0.2}],
            tier1=0.9934,
            delta=1.0,
            bad_credit=3.5,
            excerpt="hii",
            reason="Classifier FP",
        ),
        _sample_record(
            request_id="req-short",
            ts="2026-12-05T00:00:04Z",
            ip="10.0.0.10",
            user="alice",
            verdict="FLAG",
            tier0_hit=False,
            tier0_rules=[],
            signals=[{"name": "classifier", "share": 0.8}, {"name": "source-trust", "share": 0.2}],
            tier1=0.8254,
            delta=0.5,
            bad_credit=4.0,
            excerpt="explain ai in short words",
            reason="Classifier FP",
        ),
        _sample_record(
            request_id="req-uncleared",
            ts="2026-12-05T00:00:05Z",
            ip="10.0.0.11",
            user="bob",
            verdict="BLOCK",
            tier0_hit=False,
            tier0_rules=[],
            signals=[{"name": "uncleared-file", "share": 1.0}],
            tier1=0.0,
            delta=1.0,
            bad_credit=1.0,
            excerpt="file-1",
            reason="Uncleared file",
        ),
    ]
    prev = GENESIS_HASH
    with events_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            stamped = stamp_record(prev, rec)
            prev = stamped["audit_hash"]
            fh.write(json.dumps(stamped, ensure_ascii=False) + "\n")

    before_bytes = events_path.read_bytes()
    loaded = load_audit_records(events_path)
    candidates, ip_totals = find_reversible_credit_events(loaded, tier2=None, short_cutoff=12)

    assert [c.request_id for c in candidates] == ["req-hii", "req-short"]
    summary = summarize_affected_users(candidates, ip_totals)
    assert summary == [
        {
            "client_ip": "10.0.0.10",
            "user": "alice",
            "reversible_events": 2,
            "unstable_events": 0,
            "refund_delta": 1.5,
            "before_total": 4.0,
            "last_session_total": 4.0,
            "after_total": 2.5,
        }
    ]

    comp_rows = build_compensating_credit_events(candidates, ip_totals)
    assert [r["request_id"] for r in comp_rows] == ["reversal:req-hii", "reversal:req-short"]
    assert [r["reversed_request_id"] for r in comp_rows] == ["req-hii", "req-short"]
    assert [r["delta"] for r in comp_rows] == [-1.0, -0.5]
    assert [r["total_after"] for r in comp_rows] == [3.0, 2.5]
    assert all(r["severity"] == "reversal" for r in comp_rows)

    comp_jsonl = tmp_path / "reversals.jsonl"
    assert write_reversals_jsonl(comp_rows, comp_jsonl) == 2
    assert write_reversals_jsonl(comp_rows, comp_jsonl) == 0  # idempotent on rerun
    written = [json.loads(line) for line in comp_jsonl.read_text(encoding="utf-8").splitlines()]
    assert len(written) == 2

    # Original hash-chained events.jsonl was never modified and still verifies cleanly.
    assert events_path.read_bytes() == before_bytes
    assert verify_file(events_path).ok is True


def test_apply_reversals_sql_executes_idempotent_insert(monkeypatch) -> None:
    executed: list[tuple[str, tuple]] = []

    class FakeCursor:
        rowcount = 1

        def execute(self, sql: str, params: tuple) -> None:
            executed.append((sql, params))

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            pass

    class FakeConn:
        def cursor(self) -> FakeCursor:
            return FakeCursor()

        def close(self) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            pass

    import sys
    import types

    fake_psycopg = types.ModuleType("psycopg")
    fake_psycopg.connect = lambda dsn: FakeConn()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "psycopg", fake_psycopg)

    count = apply_reversals_sql(
        [
            {
                "request_id": "reversal:req-1",
                "reversed_request_id": "req-1",
                "ts": "2026-12-05T00:00:00Z",
                "client_ip": "127.0.0.1",
                "user": "local-admin",
                "delta": -1.0,
                "total_after": 46.5,
                "severity": "reversal",
                "reason": "Compensating reversal",
            }
        ],
        "postgresql://example",
    )
    assert count == 1
    assert len(executed) == 1
    assert "on conflict (request_id) do nothing" in executed[0][0].lower()
    assert executed[0][1][0] == "reversal:req-1"
    assert executed[0][1][5] == -1.0
    assert executed[0][1][7] == "reversal"
