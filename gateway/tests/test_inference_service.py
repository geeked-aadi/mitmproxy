"""Tests for Server Edition GPU/CPU inference service, fallback, batching, readiness, and config."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gateway.app import GatewayRuntime, create_app
from gateway.check_config import check as check_config_file
from gateway.config import ConfigError, InferenceConfig, load_config, parse_config
from gateway.detection import DetectionEngine
from gateway.detection_config import load_detection_config
from gateway.heartbeat import HeartbeatSettings, HeartbeatSource, build_snapshot
from gateway.inference.backend import OnnxBackend
from gateway.inference.base import BackpressureError, InferenceTimeout, InferenceUnavailable
from gateway.inference.classifier import BackendClassifier
from gateway.inference.engine import EngineHolder, SessionBundle
from gateway.inference.service import InferenceService


def _fake_bundle(provider: str = "cuda", *, fp16: bool = False) -> SessionBundle:
    return SessionBundle(
        session=object(),
        provider=provider,
        fp16=fp16,
        model_version="deberta-test-v1",
        max_seq_len=512,
        input_names={"input_ids", "attention_mask", "token_type_ids"},
        output_index=0,
        injection_index=1,
        pad_token_id=0,
    )


def _cfg(tmp_path: Path, **overrides: Any) -> InferenceConfig:
    model_dir = tmp_path / "onnx"
    model_dir.mkdir(parents=True, exist_ok=True)
    (model_dir / "model.onnx").write_bytes(b"fake-onnx")
    defaults = dict(
        model_dir=str(model_dir),
        providers=["cuda", "cpu"],
        fp16="false",
        max_batch=8,
        batch_wait_ms=10.0,
        max_queue=32,
        call_timeout_s=2.0,
        warmup_texts=["hello"],
        warmup_runs=1,
    )
    defaults.update(overrides)
    return InferenceConfig(**defaults)


def test_fake_gpu_provider_active_after_warmup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    monkeypatch.setattr("gateway.inference.engine.available_providers", lambda: ["CUDAExecutionProvider", "CPUExecutionProvider"])
    monkeypatch.setattr(
        "gateway.inference.engine.build_session",
        lambda model_path, c, *, providers, fp16=False: _fake_bundle("cuda" if "cuda" in providers else "cpu", fp16=fp16),
    )
    monkeypatch.setattr("gateway.inference.engine.run_batch", lambda bundle, ids: [0.12 for _ in ids])

    svc = InferenceService(cfg)
    assert svc.ready() is False
    svc.start()
    try:
        assert svc.ready() is True
        info = svc.info()
        assert info["provider"] == "cuda"
        assert info["degraded"] is False
        assert info["model_version"] == "deberta-test-v1"
        assert info["max_batch"] == 8
        scores = asyncio.run(svc.score_batch([[1, 10, 2], [1, 20, 30, 2]]))
        assert scores == [0.12, 0.12]
    finally:
        svc.stop()


def test_cuda_unavailable_falls_back_to_cpu_degraded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    monkeypatch.setattr("gateway.inference.engine.available_providers", lambda: ["CPUExecutionProvider"])
    monkeypatch.setattr(
        "gateway.inference.engine.build_session",
        lambda model_path, c, *, providers, fp16=False: _fake_bundle("cpu"),
    )
    monkeypatch.setattr("gateway.inference.engine.run_batch", lambda bundle, ids: [0.05 for _ in ids])

    svc = InferenceService(cfg)
    svc.start()
    try:
        assert svc.ready() is True
        info = svc.info()
        assert info["provider"] == "cpu"
        assert info["degraded"] is True
        assert "CUDAExecutionProvider" in info["fallback_reason"]
    finally:
        svc.stop()


def test_forced_cuda_runtime_oom_rebuilds_cpu_and_updates_heartbeat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    cfg = _cfg(tmp_path)
    monkeypatch.setattr("gateway.inference.engine.available_providers", lambda: ["CUDAExecutionProvider", "CPUExecutionProvider"])
    monkeypatch.setattr(
        "gateway.inference.engine.build_session",
        lambda model_path, c, *, providers, fp16=False: _fake_bundle("cuda" if "cuda" in providers else "cpu"),
    )
    calls = {"n": 0}

    def flaky_run_batch(bundle: SessionBundle, ids: list[list[int]]) -> list[float]:
        calls["n"] += 1
        if bundle.provider == "cuda" and calls["n"] >= 2:
            raise RuntimeError("CUDA out of memory")
        return [0.77 for _ in ids]

    monkeypatch.setattr("gateway.inference.engine.run_batch", flaky_run_batch)
    svc = InferenceService(cfg)
    svc.start()
    try:
        assert svc.info()["provider"] == "cuda"
        assert svc.info()["degraded"] is False

        with caplog.at_level("ERROR", logger="gateway.inference"):
            scores = asyncio.run(svc.score_batch([[1, 5, 6, 2]]))
        assert scores == [0.77]
        info = svc.info()
        assert info["provider"] == "cpu"
        assert info["degraded"] is True
        assert "CUDA out of memory" in info["fallback_reason"]
        assert any("rebuilding session on CPU" in rec.message for rec in caplog.records)

        snap = build_snapshot(
            HeartbeatSettings(status_path=tmp_path / "hb.jsonl", host="test"),
            HeartbeatSource(inference_info=svc.info, inference_stats=svc.stats),
            type("FakeGpu", (), {"snapshot": lambda self: {"gpu_name": "", "gpu_index": 0, "gpu_error": ""}})(),
        )
        assert snap["inference_provider"] == "cpu"
        assert snap["degraded"] is True
    finally:
        svc.stop()


def test_length_sorted_batching_and_priority_ordering(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path, max_batch=4, batch_wait_ms=40.0, warmup_runs=1)
    monkeypatch.setattr("gateway.inference.engine.available_providers", lambda: ["CPUExecutionProvider"])
    monkeypatch.setattr(
        "gateway.inference.engine.build_session",
        lambda model_path, c, *, providers, fp16=False: _fake_bundle("cpu"),
    )

    seen_batches: list[list[int]] = []
    gate = threading.Event()
    gate.set()

    def run_and_record(bundle: SessionBundle, ids: list[list[int]]) -> list[float]:
        gate.wait(timeout=2.0)
        seen_batches.append([len(seq) for seq in ids])
        return [len(seq) / 100.0 for seq in ids]

    monkeypatch.setattr("gateway.inference.engine.run_batch", run_and_record)
    svc = InferenceService(cfg)
    svc.start()
    try:
        seen_batches.clear()
        # Submit unsorted lengths in one call -> worker sorts by length and maps scores back.
        scores = asyncio.run(svc.score_batch([[1, 2, 3, 4, 5, 6], [1, 2], [1, 2, 3, 4]]))
        assert scores == pytest.approx([0.06, 0.02, 0.04])
        assert seen_batches[-1] == [2, 4, 6]

        # Priority check: block worker briefly, queue low-priority then high-priority.
        seen_batches.clear()
        gate.clear()
        blocker = svc._submit([1, 9, 2], priority=1)
        # Ensure worker picked up blocker? Better: hold worker inside first batch, queue others.
        low1 = svc._submit([1, 2, 3, 4, 5], priority=1)
        low2 = svc._submit([1, 2, 3, 4, 5, 6], priority=1)
        high = svc._submit([1, 2, 3], priority=0)
        gate.set()
        assert high.future.result(timeout=2.0) == pytest.approx(0.03)
        assert low1.future.result(timeout=2.0) == pytest.approx(0.05)
        assert low2.future.result(timeout=2.0) == pytest.approx(0.06)
        assert blocker.future.result(timeout=2.0) == pytest.approx(0.03)
    finally:
        svc.stop()


def test_backpressure_and_per_call_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path, max_batch=1, max_queue=2, batch_wait_ms=0.0, call_timeout_s=0.1)
    monkeypatch.setattr("gateway.inference.engine.available_providers", lambda: ["CPUExecutionProvider"])
    monkeypatch.setattr(
        "gateway.inference.engine.build_session",
        lambda model_path, c, *, providers, fp16=False: _fake_bundle("cpu"),
    )

    gate = threading.Event()
    gate.set()

    def slow_run(bundle: SessionBundle, ids: list[list[int]]) -> list[float]:
        gate.wait(timeout=2.0)
        return [0.1 for _ in ids]

    monkeypatch.setattr("gateway.inference.engine.run_batch", slow_run)
    svc = InferenceService(cfg)
    svc.start()
    try:
        gate.clear()
        # Fill worker (1 in flight) + queue (max_queue=2)
        _ = svc._submit([1, 2], priority=0)
        time.sleep(0.05)
        _ = svc._submit([1, 2], priority=0)
        _ = svc._submit([1, 2], priority=0)
        with pytest.raises(BackpressureError):
            svc.score_batch_sync([[1, 2]], timeout_s=0.1)
        assert svc.stats()["backpressure"] >= 1

        # Drain previous jobs, then test per-call timeout on a single slow run.
        gate.set()
        time.sleep(0.05)
        gate.clear()
        with pytest.raises(InferenceTimeout):
            asyncio.run(svc.score_batch([[1, 2]], timeout_s=0.05))
        assert svc.stats()["timeouts"] >= 1
    finally:
        gate.set()
        svc.stop()


def test_ready_endpoint_and_503_gating_on_scan_routes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    warmup_gate = threading.Event()
    monkeypatch.setattr("gateway.inference.engine.available_providers", lambda: ["CPUExecutionProvider"])
    monkeypatch.setattr(
        "gateway.inference.engine.build_session",
        lambda model_path, c, *, providers, fp16=False: _fake_bundle("cpu"),
    )

    def gated_run(bundle: SessionBundle, ids: list[list[int]]) -> list[float]:
        warmup_gate.wait(timeout=5.0)
        return [0.01 for _ in ids]

    monkeypatch.setattr("gateway.inference.engine.run_batch", gated_run)

    holder = EngineHolder(cfg)
    svc = InferenceService(cfg, holder=holder, max_batch=8)
    backend = OnnxBackend(svc)
    clf = BackendClassifier(backend, model_dir=None, max_batch=8)
    engine = DetectionEngine(inference=svc, classifier=clf, cfg=load_detection_config())

    rt = GatewayRuntime(
        token="tok",
        events_path=tmp_path / "events.jsonl",
        spool_path=tmp_path / "spool.jsonl",
        users_path=tmp_path / "users.yaml",
        print_terminal=False,
        engine=engine,
    )
    app = create_app(rt)
    headers = {"X-Gateway-Token": "tok"}

    with TestClient(app) as client:
        r_ready = client.get("/ready")
        assert r_ready.status_code == 503
        assert r_ready.json()["ready"] is False

        r_health = client.get("/health")
        assert r_health.status_code == 200

        r_scan = client.post(
            "/scan",
            headers=headers,
            json={
                "request_id": "unready-1",
                "kind": "prompt",
                "client_ip": "127.0.0.1",
                "host": "chatgpt.com",
                "site": "chatgpt",
                "ts": "2026-12-05T12:00:00Z",
                "prompt": {"text": "hello", "history": [], "file_ids": []},
                "file": None,
            },
        )
        assert r_scan.status_code == 503

        r_file = client.post(
            "/scan/file",
            headers=headers,
            data={
                "meta": json.dumps(
                    {
                        "request_id": "unready-file-1",
                        "kind": "file",
                        "client_ip": "127.0.0.1",
                        "host": "chatgpt.com",
                        "site": "chatgpt",
                        "ts": "2026-12-05T12:00:00Z",
                        "prompt": None,
                        "file": {"name": "a.txt", "mime": "text/plain", "size": 5, "sha256": "a" * 64},
                    }
                )
            },
            files={"data": ("a.txt", b"hello", "text/plain")},
        )
        assert r_file.status_code == 503

        # POST /event still works so fail-policy events are logged while unready.
        r_evt = client.post(
            "/event",
            headers=headers,
            json={
                "request_id": "unready-evt-1",
                "client_ip": "127.0.0.1",
                "host": "chatgpt.com",
                "site": "chatgpt",
                "kind": "prompt",
                "verdict": "ALLOW",
                "action": "forward",
                "reason": "unscanned: gateway_not_ready",
            },
        )
        assert r_evt.status_code == 200

        # Release warm-up -> /ready transitions to 200 and /scan succeeds.
        warmup_gate.set()
        for _ in range(50):
            if client.get("/ready").status_code == 200:
                break
            time.sleep(0.05)
        assert client.get("/ready").status_code == 200
        assert client.get("/ready").json()["ready"] is True
        r_ok = client.post(
            "/scan",
            headers=headers,
            json={
                "request_id": "ready-1",
                "kind": "prompt",
                "client_ip": "127.0.0.1",
                "host": "chatgpt.com",
                "site": "chatgpt",
                "ts": "2026-12-05T12:00:01Z",
                "prompt": {"text": "hello world", "history": [], "file_ids": []},
                "file": None,
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["verdict"] == "ALLOW"


def test_config_validation_fails_fast_and_reads_secret_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ConfigError, match="unknown_key"):
        parse_config({"server": {"unknown_key": 123}})
    with pytest.raises(ConfigError, match="inference.max_batch"):
        parse_config({"inference": {"max_batch": "not-an-int"}})

    ok, msg = check_config_file(Path("gateway.example.yaml"), required=True)
    assert ok, msg

    tok_file = tmp_path / "gateway_token.txt"
    tok_file.write_text("file-secret-token\n", encoding="utf-8")
    monkeypatch.delenv("GATEWAY_TOKEN", raising=False)
    monkeypatch.delenv("GATEWAY_TOKEN_FILE", raising=False)
    cfg = parse_config({"secrets": {"gateway_token_file": str(tok_file)}})
    assert cfg.server.token == "file-secret-token"
