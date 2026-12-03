"""Tests for tools/gen_events.py: contract validity, chaining, scenarios."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from shared.audit_chain import verify_file
from tools.gen_events import (
    FLAGGED_TEXT,
    DEFAULT_USERS_YAML,
    GeneratorConfig,
    generate,
    load_users,
    write_fresh,
)

REQUIRED_FIELDS = {
    "request_id",
    "ts",
    "client_ip",
    "user",
    "host",
    "site",
    "kind",
    "file",
    "mode",
    "score",
    "trust",
    "tier0",
    "tier1",
    "tier2",
    "signals",
    "verdict",
    "action",
    "latency_ms",
    "reason",
    "bad_credit",
    "bad_credit_delta",
    "excerpt",
    "synthetic_text",
    "prev_hash",
    "audit_hash",
}


def config(tmp_path: Path, **overrides: object) -> GeneratorConfig:
    base = GeneratorConfig(
        users=[("10.0.0.10", "analyst"), ("10.0.0.11", "engineer-2")],
        out_path=tmp_path / "events.jsonl",
        spool_path=tmp_path / "spool.jsonl",
        count=10,
        seed=3,
    )
    for key, value in overrides.items():
        setattr(base, key, value)
    return base


def test_load_users_reads_repo_yaml() -> None:
    users = load_users(DEFAULT_USERS_YAML)
    assert users, "config/users.yaml should exist"
    assert all(isinstance(ip, str) and isinstance(name, str) for ip, name in users)


def test_load_users_falls_back_when_missing(tmp_path: Path) -> None:
    assert load_users(tmp_path / "missing.yaml")


@pytest.mark.parametrize("scenario", ["clean", "flagged", "blocked", "burst", "mixed"])
def test_every_scenario_is_contract_valid(tmp_path: Path, scenario: str) -> None:
    cfg = config(tmp_path, scenario=scenario)
    records = write_fresh(generate(cfg), cfg.out_path)
    assert records, f"{scenario} produced nothing"
    for record in records:
        assert set(record) == REQUIRED_FIELDS
        assert record["site"] in ("chatgpt", "claude", "gemini", "api")
        assert record["kind"] in ("prompt", "file")
        assert record["verdict"] in ("ALLOW", "FLAG", "BLOCK")
        assert record["action"] in ("forward", "warn_forward", "synthetic_reply", "403")
        assert record["mode"] in ("MONITOR", "ENFORCE")
        assert 0.0 <= record["score"] <= 1.0
        assert 0.0 <= record["trust"] <= 1.0
        assert len(record["request_id"]) > 4
        assert record["request_id"].startswith("req-")
        assert len(record["audit_hash"]) == 64
        assert len(record["prev_hash"]) == 64
        json.dumps(record)


def test_allowed_records_store_no_content(tmp_path: Path) -> None:
    records = generate(config(tmp_path, scenario="clean", count=40))
    for record in records:
        if record["verdict"] == "ALLOW":
            assert record["excerpt"] is None
            assert record["synthetic_text"] is None


def test_flagged_and_blocked_have_reason_synthetic_and_excerpt(tmp_path: Path) -> None:
    records = generate(config(tmp_path, scenario="mixed", count=60))
    flagged = [r for r in records if r["verdict"] != "ALLOW"]
    assert flagged
    for record in flagged:
        assert record["reason"]
        assert record["excerpt"]
        assert record["synthetic_text"] == FLAGGED_TEXT.format(reason=record["reason"])


def test_blocked_records_carry_bad_credit(tmp_path: Path) -> None:
    records = generate(config(tmp_path, scenario="blocked", count=8))
    for record in records:
        assert record["verdict"] == "BLOCK"
        assert record["bad_credit_delta"] > 0
        assert record["bad_credit"] > 0


def test_burst_uses_one_ip(tmp_path: Path) -> None:
    records = generate(config(tmp_path, scenario="burst", count=30, burst=30))
    assert {record["client_ip"] for record in records} == {"10.0.0.10"}


def test_fresh_write_produces_a_valid_chain(tmp_path: Path) -> None:
    cfg = config(tmp_path, scenario="mixed", count=15)
    write_fresh(generate(cfg), cfg.out_path)
    report = verify_file(cfg.out_path)
    assert report.ok
    assert report.total == 15


def test_generation_is_deterministic_for_a_seed(tmp_path: Path) -> None:
    first = generate(config(tmp_path, seed=11))
    second = generate(config(tmp_path, seed=11))
    assert first == second
    third = generate(config(tmp_path, seed=12))
    assert first != third


def test_blocked_file_records_have_file_metadata(tmp_path: Path) -> None:
    records = generate(config(tmp_path, scenario="blocked", count=40))
    file_records = [record for record in records if record["kind"] == "file"]
    assert file_records, "expected at least one blocked file record"
    for record in file_records:
        assert record["file"]["name"]
        assert len(record["file"]["sha256"]) == 64


def test_cli_writes_appendable_chain(tmp_path: Path) -> None:
    out = tmp_path / "events.jsonl"
    base = [sys.executable, "tools/gen_events.py", "--scenario", "clean", "--count", "3", "--out", str(out)]
    subprocess.run(base, check=True, cwd=Path(__file__).resolve().parents[2], capture_output=True)
    subprocess.run(base + ["--append"], check=True, cwd=Path(__file__).resolve().parents[2], capture_output=True)
    report = verify_file(out)
    assert report.ok
    assert report.total == 6
