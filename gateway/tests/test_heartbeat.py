"""Tests for the heartbeat: snapshot assembly, NVML degradation, webhook debounce."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gateway.heartbeat import (
    GpuReader,
    HeartbeatSettings,
    HeartbeatSource,
    HeartbeatWriter,
    build_snapshot,
    status_row,
)


class FakeGpu:
    def __init__(self, data: dict | None = None) -> None:
        self.data = data or {
            "gpu_name": "NVIDIA RTX A2000 8GB Laptop GPU",
            "gpu_index": 0,
            "gpu_error": "",
            "gpu_util_pct": 42.0,
            "gpu_mem_used_mb": 2048.0,
            "gpu_mem_total_mb": 8192.0,
            "gpu_temp_c": 61.0,
            "gpu_power_w": 31.5,
            "gpu_power_limit_w": 40.0,
            "gpu_clock_sm_mhz": 1200.0,
            "gpu_clock_mem_mhz": 5501.0,
            "gpu_throttle_reasons": [],
        }
        self.closed = False

    def snapshot(self) -> dict:
        return dict(self.data)

    def close(self) -> None:
        self.closed = True

    def name(self) -> str:
        return self.data.get("gpu_name", "")


def _settings(tmp_path: Path, **kwargs: object) -> HeartbeatSettings:
    return HeartbeatSettings(
        enabled=True,
        interval_s=1.0,
        status_path=tmp_path / "heartbeat.jsonl",
        host="testhost",
        **kwargs,
    )


def _source(**overrides: object) -> HeartbeatSource:
    info = {
        "ready": True,
        "provider": "cuda",
        "fp16": False,
        "degraded": False,
        "fallback_reason": "",
        "model_version": "m1",
        "queue_depth": 3,
        "queue_max": 64,
    }
    stats = {"p50_ms": 12.0, "p95_ms": 18.0, "p99_ms": 22.0, "batches": 9, "windows": 27, "backpressure": 0, "timeouts": 0}
    info.update(overrides)
    return HeartbeatSource(
        inference_info=lambda: info,
        inference_stats=lambda: stats,
        detection_stats=lambda: {"scans": 100, "blocks": 4, "flags": 2},
        audit_stats=lambda: {"queue_depth": 0, "records": 100, "head_hash": "a" * 64, "rotations": 1, "errors": 0},
        sync_status=lambda: {"pending": 7, "last_error": ""},
    )


def test_snapshot_status_ok_when_ready_and_gpu_healthy(tmp_path: Path) -> None:
    snap = build_snapshot(_settings(tmp_path), _source(), FakeGpu())
    assert snap["status"] == "ok"
    assert snap["inference_ready"] is True
    assert snap["inference_provider"] == "cuda"
    assert snap["gpu_name"] == "NVIDIA RTX A2000 8GB Laptop GPU"
    assert snap["gpu_temp_c"] == 61.0
    assert snap["sync_pending"] == 7
    assert snap["errors"] == []


def test_snapshot_status_error_when_not_ready(tmp_path: Path) -> None:
    snap = build_snapshot(_settings(tmp_path), _source(ready=False, degraded=True), FakeGpu())
    assert snap["status"] == "error"
    assert snap["degraded"] is True


def test_gpu_failure_degrades_but_keeps_heartbeat(tmp_path: Path) -> None:
    bad_gpu = FakeGpu({"gpu_name": "", "gpu_index": 0, "gpu_error": "NVML unavailable", "gpu_throttle_reasons": []})
    snap = build_snapshot(_settings(tmp_path), _source(), bad_gpu)
    assert snap["status"] == "degraded"
    assert any("gpu:" in err for err in snap["errors"])
    assert snap["gpu_name"] == ""


def test_broken_source_probe_is_isolated(tmp_path: Path) -> None:
    def boom() -> dict:
        raise RuntimeError("probe failed")

    source = HeartbeatSource(inference_info=lambda: {"ready": True}, audit_stats=boom)
    snap = build_snapshot(_settings(tmp_path), source, FakeGpu())
    assert snap["status"] == "degraded"
    assert snap["inference_ready"] is True
    assert any("audit_stats" in err for err in snap["errors"])


def test_nvml_absent_is_reported_not_raised() -> None:
    reader = GpuReader(0)
    snap = reader.snapshot()
    assert "gpu_error" in snap
    if not reader.available:
        assert snap["gpu_error"]
    reader.close()


def test_writer_appends_jsonl_and_trims(tmp_path: Path) -> None:
    settings = _settings(tmp_path, max_lines=5)
    writer = HeartbeatWriter(settings, _source(), gpu=FakeGpu())
    for _ in range(5):
        writer.tick()
    lines = (tmp_path / "heartbeat.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5
    assert json.loads(lines[-1])["status"] == "ok"
    assert writer.last() is not None


def test_webhook_waits_for_threshold(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class FakeResponse:
        status = 200

        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    def fake_urlopen(request, timeout=0):  # noqa: ANN001
        calls.append(request.full_url)
        return FakeResponse()

    monkeypatch.setattr("gateway.heartbeat.urllib.request.urlopen", fake_urlopen)
    settings = _settings(tmp_path, webhook_url="https://hooks.test/x", webhook_after_missed=3)
    writer = HeartbeatWriter(settings, _source(ready=False), gpu=FakeGpu())

    writer.tick()
    writer.tick()
    assert calls == []
    writer.tick()
    assert len(calls) == 1


def test_no_webhook_when_healthy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(*_a: object, **_k: object) -> None:
        raise AssertionError("webhook must not fire when healthy")

    monkeypatch.setattr("gateway.heartbeat.urllib.request.urlopen", fake_urlopen)
    writer = HeartbeatWriter(
        _settings(tmp_path, webhook_url="https://hooks.test/x"),
        _source(),
        gpu=FakeGpu(),
    )
    for _ in range(4):
        writer.tick()


def test_status_row_matches_gateway_status_columns(tmp_path: Path) -> None:
    snap = build_snapshot(_settings(tmp_path), _source(), FakeGpu())
    row = status_row(snap)
    assert row["status"] == "ok"
    assert row["proxy_up"] is True
    assert row["gateway_up"] is True
    assert row["gpu_mem_total_mb"] == 8192.0
    assert row["gpu_throttle_reasons"] == []
    assert row["details"]["queue_max"] == 64
    assert len(row["audit_last_hash"]) == 64


def test_webhook_fires_when_spool_keeps_growing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class FakeResponse:
        status = 200

        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    monkeypatch.setattr(
        "gateway.heartbeat.urllib.request.urlopen",
        lambda req, timeout=0: (calls.append(req.full_url), FakeResponse())[1],
    )
    pending_val = {"n": 0}
    src = HeartbeatSource(
        inference_info=lambda: {"ready": True, "provider": "cuda"},
        sync_status=lambda: {"pending": pending_val["n"], "spool_size": pending_val["n"] * 100},
    )
    writer = HeartbeatWriter(
        _settings(tmp_path, webhook_url="https://hooks.test/spool", webhook_after_missed=3),
        src,
        gpu=FakeGpu(),
    )
    for n in (5, 10, 15):
        pending_val["n"] = n
        writer.tick()
    assert len(calls) == 1
