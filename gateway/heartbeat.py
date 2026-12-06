"""Heartbeat: one JSONL status snapshot per interval, GPU telemetry included.

The heartbeat is the panel's view of "is this box healthy *right now*": inference
readiness, the provider the session is actually using, queue depth, latency
percentiles, audit/sync backlog, and NVIDIA GPU telemetry (utilisation, memory,
temperature, power, clocks and throttle reasons).

It is deliberately a plain thread, not asyncio, and it owns no request-path work:

* telemetry comes from NVML through ``nvidia-ml-py`` (``pynvml``). That package is a
  pure ctypes binding — no CUDA toolkit, no driver development files. If NVML is
  missing or the call fails, the GPU block is ``null`` and ``gpu_error`` says why; a
  CPU-only host still produces a complete heartbeat.
* each snapshot is appended as one line to ``heartbeat.status_path`` (so the box is
  diagnosable with no database) and optionally handed to a ``sink`` that pushes it to
  ``public.gateway_status``.
* a webhook fires after ``webhook_after_missed`` consecutive failed probes, never on
  the first blip, and the alert is rate-limited by that counter.

Everything here is best-effort: a missing GPU, a dead proxy or an unreachable webhook
must never take the gateway down, so every probe is individually guarded and the
reason is recorded in the snapshot.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

LOG = logging.getLogger("gateway.heartbeat")

# NVML field ids used below, resolved lazily so a missing library never breaks import.
_GPU_FIELDS = (
    "gpu_util_pct",
    "gpu_mem_used_mb",
    "gpu_mem_total_mb",
    "gpu_temp_c",
    "gpu_power_w",
    "gpu_power_limit_w",
    "gpu_clock_sm_mhz",
    "gpu_clock_mem_mhz",
)


class StatusSink(Protocol):
    """What the heartbeat needs to persist a snapshot remotely."""

    def push_status(self, row: dict[str, Any]) -> None: ...


# ---------------------------------------------------------------------------
# GPU telemetry (NVML)
# ---------------------------------------------------------------------------


class GpuReader:
    """Read NVIDIA telemetry through NVML; degrade to ``None`` when unavailable."""

    def __init__(self, index: int = 0) -> None:
        self.index = max(0, int(index))
        self._nvml: Any | None = None
        self._handle: Any | None = None
        self._init_error: str = ""
        self._init()

    def _init(self) -> None:
        try:
            import pynvml  # type: ignore[import-not-found]

            pynvml.nvmlInit()
            self._nvml = pynvml
            self._handle = pynvml.nvmlDeviceGetHandleByIndex(self.index)
        except Exception as exc:  # noqa: BLE001 - no GPU / no driver binding
            self._nvml = None
            self._handle = None
            self._init_error = f"{type(exc).__name__}: {exc}"

    @property
    def available(self) -> bool:
        return self._nvml is not None and self._handle is not None

    @property
    def init_error(self) -> str:
        return self._init_error

    def name(self) -> str:
        if not self.available:
            return ""
        try:
            value = self._nvml.nvmlDeviceGetName(self._handle)
            return value.decode("utf-8", "ignore") if isinstance(value, bytes) else str(value)
        except Exception:  # noqa: BLE001
            return ""

    def _throttle_reasons(self) -> list[str]:
        reasons: list[str] = []
        nvml = self._nvml
        try:
            bits = int(nvml.nvmlDeviceGetCurrentClocksThrottleReasons(self._handle))
        except Exception:  # noqa: BLE001 - not every driver/vGPU exposes this
            return reasons
        table = {
            "gpu_idle": getattr(nvml, "nvmlClocksThrottleReasonGpuIdle", 0x1),
            "applications_clocks_setting": getattr(nvml, "nvmlClocksThrottleReasonApplicationsClocksSetting", 0x2),
            "sw_power_cap": getattr(nvml, "nvmlClocksThrottleReasonSwPowerCap", 0x4),
            "hw_slowdown": getattr(nvml, "nvmlClocksThrottleReasonHwSlowdown", 0x8),
            "sync_boost": getattr(nvml, "nvmlClocksThrottleReasonSyncBoost", 0x10),
            "sw_thermal_slowdown": getattr(nvml, "nvmlClocksThrottleReasonSwThermalSlowdown", 0x20),
            "hw_thermal_slowdown": getattr(nvml, "nvmlClocksThrottleReasonHwThermalSlowdown", 0x40),
            "hw_power_brake_slowdown": getattr(nvml, "nvmlClocksThrottleReasonHwPowerBrakeSlowdown", 0x80),
            "display_clock_setting": getattr(nvml, "nvmlClocksThrottleReasonDisplayClockSetting", 0x100),
        }
        for label, bit in table.items():
            if bit and bits & bit:
                reasons.append(label)
        return reasons

    def snapshot(self) -> dict[str, Any]:
        if not self.available:
            return {"gpu_name": "", "gpu_index": self.index, "gpu_error": self._init_error or "NVML unavailable"}
        nvml = self._nvml
        data: dict[str, Any] = {"gpu_name": self.name(), "gpu_index": self.index, "gpu_error": ""}
        try:
            util = nvml.nvmlDeviceGetUtilizationRates(self._handle)
            data["gpu_util_pct"] = float(util.gpu)
        except Exception:  # noqa: BLE001
            data["gpu_util_pct"] = None
        try:
            mem = nvml.nvmlDeviceGetMemoryInfo(self._handle)
            data["gpu_mem_used_mb"] = round(mem.used / (1024 * 1024), 1)
            data["gpu_mem_total_mb"] = round(mem.total / (1024 * 1024), 1)
        except Exception:  # noqa: BLE001
            data["gpu_mem_used_mb"] = None
            data["gpu_mem_total_mb"] = None
        try:
            data["gpu_temp_c"] = float(nvml.nvmlDeviceGetTemperature(self._handle, nvml.NVML_TEMPERATURE_GPU))
        except Exception:  # noqa: BLE001
            data["gpu_temp_c"] = None
        for key, call in (
            ("gpu_power_w", lambda: float(nvml.nvmlDeviceGetPowerUsage(self._handle)) / 1000.0),
            ("gpu_power_limit_w", lambda: float(nvml.nvmlDeviceGetPowerManagementLimit(self._handle)) / 1000.0),
            ("gpu_clock_sm_mhz", lambda: float(nvml.nvmlDeviceGetClockInfo(self._handle, nvml.NVML_CLOCK_SM))),
            ("gpu_clock_mem_mhz", lambda: float(nvml.nvmlDeviceGetClockInfo(self._handle, nvml.NVML_CLOCK_MEM))),
        ):
            try:
                data[key] = round(call(), 1)
            except Exception:  # noqa: BLE001 - WDDM laptops often hide power caps
                data[key] = None
        data["gpu_throttle_reasons"] = self._throttle_reasons()
        return data

    def close(self) -> None:
        if self._nvml is not None:
            try:
                self._nvml.nvmlShutdown()
            except Exception:  # noqa: BLE001
                pass
            self._nvml = None
            self._handle = None


# ---------------------------------------------------------------------------
# Config and snapshot
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class HeartbeatSettings:
    enabled: bool = True
    interval_s: float = 30.0
    status_path: Path = Path("data/audit/heartbeat.jsonl")
    gpu_index: int = 0
    host: str = ""
    gateway_version: str = "0.1.0"
    proxy_health_url: str = ""
    webhook_url: str = ""
    webhook_after_missed: int = 3
    max_lines: int = 20_000
    probe_timeout_s: float = 3.0

    @classmethod
    def from_gateway_config(cls, cfg: Any) -> HeartbeatSettings:
        hb = cfg.heartbeat
        return cls(
            enabled=bool(hb.enabled),
            interval_s=float(hb.interval_s),
            status_path=hb.status_file,
            gpu_index=int(hb.gpu_index),
            host=socket.gethostname(),
            proxy_health_url=hb.proxy_health_url or "",
            webhook_url=hb.webhook_url or "",
            webhook_after_missed=int(hb.webhook_after_missed),
        )


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _probe(url: str, timeout_s: float) -> tuple[bool, str]:
    """HTTP GET a health URL. Returns (ok, detail). Never raises."""
    if not url:
        return True, "not configured"
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as response:  # noqa: S310 - operator-supplied URL
            return 200 <= response.status < 300, f"HTTP {response.status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001 - network boundary
        return False, f"{type(exc).__name__}: {exc}"


@dataclass(slots=True)
class HeartbeatSource:
    """Everything the snapshot needs, supplied by the running gateway.

    Kept as callables so the heartbeat never imports the app and a unit test can feed
    plain dicts.
    """

    inference_info: Callable[[], Mapping[str, Any]] = dict
    inference_stats: Callable[[], Mapping[str, Any]] = dict
    detection_stats: Callable[[], Mapping[str, Any]] = dict
    audit_stats: Callable[[], Mapping[str, Any]] = dict
    sync_status: Callable[[], Mapping[str, Any]] = dict


def build_snapshot(settings: HeartbeatSettings, source: HeartbeatSource, gpu: GpuReader) -> dict[str, Any]:
    """Assemble one status snapshot. Every probe is isolated."""
    errors: list[str] = []

    def _call(fn: Callable[[], Mapping[str, Any]], label: str) -> dict[str, Any]:
        try:
            value = fn()
            return dict(value) if isinstance(value, Mapping) else {}
        except Exception as exc:  # noqa: BLE001 - one bad probe must not lose the heartbeat
            errors.append(f"{label}: {type(exc).__name__}: {exc}")
            return {}

    info = _call(source.inference_info, "inference_info")
    istats = _call(source.inference_stats, "inference_stats")
    dstats = _call(source.detection_stats, "detection_stats")
    astats = _call(source.audit_stats, "audit_stats")
    sstats = _call(source.sync_status, "sync_status")

    proxy_ok, proxy_detail = _probe(settings.proxy_health_url, settings.probe_timeout_s)
    if not proxy_ok:
        errors.append(f"proxy_health: {proxy_detail}")

    ready = bool(info.get("ready", False))
    degraded = bool(info.get("degraded", False))

    gpu_data = gpu.snapshot()
    if gpu_data.get("gpu_error"):
        errors.append(f"gpu: {gpu_data['gpu_error']}")

    if not ready:
        status = "error"
    elif degraded or errors:
        status = "degraded"
    else:
        status = "ok"

    snapshot: dict[str, Any] = {
        "ts": _utc_now(),
        "host": settings.host or socket.gethostname(),
        "gateway_version": settings.gateway_version,
        "status": status,
        "inference_provider": str(info.get("provider") or "unknown"),
        "inference_fp16": bool(info.get("fp16", False)),
        "inference_ready": ready,
        "degraded": degraded or not ready,
        "fallback_reason": str(info.get("fallback_reason") or ""),
        "model_version": str(info.get("model_version") or ""),
        "queue_depth": int(info.get("queue_depth") or 0),
        "queue_max": int(info.get("queue_max") or 0),
        "p50_ms": istats.get("p50_ms"),
        "p95_ms": istats.get("p95_ms"),
        "p99_ms": istats.get("p99_ms"),
        "batches_total": int(istats.get("batches") or 0),
        "windows_total": int(istats.get("windows") or 0),
        "backpressure_total": int(istats.get("backpressure") or 0),
        "timeouts_total": int(istats.get("timeouts") or 0),
        "scans_total": int(dstats.get("scans") or 0),
        "blocks_total": int(dstats.get("blocks") or 0),
        "flags_total": int(dstats.get("flags") or 0),
        "degraded_scans": int(dstats.get("degraded") or 0),
        "partially_scanned_scans": int(dstats.get("partially_scanned") or 0),
        "partial_scan_count": int(dstats.get("partially_scanned") or 0),
        "failed_count": int(istats.get("errors") or 0) + int(astats.get("errors") or 0),
        "audit_queue_depth": int(astats.get("queue_depth") or 0),
        "audit_records": int(astats.get("records") or 0),
        "audit_last_hash": astats.get("head_hash"),
        "audit_rotations": int(astats.get("rotations") or 0),
        "audit_errors": int(astats.get("errors") or 0),
        "sync_pending": int(sstats.get("pending") or 0),
        "spool_size": int(sstats.get("spool_size") or 0),
        "sync_lag_ms": sstats.get("sync_lag_ms"),
        "sync_last_error": str(sstats.get("last_error") or ""),
        "proxy_up": bool(proxy_ok),
        "gateway_up": True,
        "proxy_healthy": proxy_ok,
        "proxy_detail": proxy_detail,
        "errors": errors,
    }
    snapshot.update({key: gpu_data.get(key) for key in _GPU_FIELDS})
    snapshot["gpu_name"] = gpu_data.get("gpu_name", "")
    snapshot["gpu_index"] = gpu_data.get("gpu_index")
    snapshot["gpu_throttle_reasons"] = gpu_data.get("gpu_throttle_reasons") or []
    snapshot["gpu_error"] = gpu_data.get("gpu_error", "")
    return snapshot


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------


class HeartbeatWriter:
    """Append snapshots to JSONL, trim to ``max_lines``, and push to the sink."""

    def __init__(
        self,
        settings: HeartbeatSettings,
        source: HeartbeatSource,
        *,
        gpu: GpuReader | None = None,
        sink: StatusSink | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self.source = source
        self.gpu = gpu if gpu is not None else GpuReader(settings.gpu_index)
        self.sink = sink
        self._clock = clock
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._misses = 0
        self._spool_growth_streak = 0
        self._last_sync_pending = 0
        self._last_snapshot: dict[str, Any] | None = None
        self._appended = 0
        settings.status_path.parent.mkdir(parents=True, exist_ok=True)

    # -- single tick --------------------------------------------------------
    def tick(self) -> dict[str, Any]:
        snapshot = build_snapshot(self.settings, self.source, self.gpu)
        self._append(snapshot)
        if self.sink is not None:
            try:
                self.sink.push_status(snapshot)
            except Exception as exc:  # noqa: BLE001 - remote push is optional
                snapshot.setdefault("errors", []).append(f"sink: {type(exc).__name__}: {exc}")
                LOG.warning("heartbeat: status push failed: %s", exc)
        self._maybe_alert(snapshot)
        with self._lock:
            self._last_snapshot = snapshot
        return snapshot

    def _append(self, snapshot: Mapping[str, Any]) -> None:
        try:
            self._trim_if_needed()
            with self.settings.status_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(snapshot, ensure_ascii=False, default=str) + "\n")
                handle.flush()
            self._appended += 1
        except OSError as exc:
            LOG.warning("heartbeat: cannot append to %s: %s", self.settings.status_path, exc)

    def _trim_if_needed(self) -> None:
        """Keep the file bounded so a long-running box never fills the disk."""
        path = self.settings.status_path
        if not path.is_file() or self.settings.max_lines <= 0:
            return
        try:
            if path.stat().st_size < 8 * 1024 * 1024:
                return
            lines = path.read_text(encoding="utf-8").splitlines()
            keep = lines[-self.settings.max_lines :]
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_text("\n".join(keep) + "\n", encoding="utf-8")
            tmp.replace(path)
        except OSError as exc:
            LOG.warning("heartbeat: trim failed: %s", exc)

    def _maybe_alert(self, snapshot: Mapping[str, Any]) -> None:
        pending = int(snapshot.get("sync_pending") or 0)
        if pending > 0 and pending > self._last_sync_pending:
            self._spool_growth_streak += 1
        else:
            self._spool_growth_streak = 0
        self._last_sync_pending = pending

        spool_growing = self._spool_growth_streak >= max(1, self.settings.webhook_after_missed)
        if snapshot.get("status") == "ok" and not spool_growing:
            self._misses = 0
            return
        if snapshot.get("status") != "ok":
            self._misses += 1
        if self._misses < max(1, self.settings.webhook_after_missed) and not spool_growing:
            return
        if not self.settings.webhook_url:
            return
        reason = "spool growing" if spool_growing and snapshot.get("status") == "ok" else str(snapshot.get("status"))
        payload = {
            "text": (
                f"gateway heartbeat {reason} on {snapshot.get('host')}: "
                f"ready={snapshot.get('inference_ready')} provider={snapshot.get('inference_provider')} "
                f"sync_pending={pending} errors={'; '.join(snapshot.get('errors') or []) or 'none'}"
            ),
            "snapshot": dict(snapshot),
        }
        try:
            request = urllib.request.Request(
                self.settings.webhook_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=self.settings.probe_timeout_s):  # noqa: S310
                pass
            self._misses = 0
            self._spool_growth_streak = 0
        except Exception as exc:  # noqa: BLE001 - alerting is best effort
            LOG.warning("heartbeat: webhook failed: %s", exc)

    # -- loop ---------------------------------------------------------------
    def run_forever(self) -> None:
        LOG.info(
            "heartbeat: every %.1fs -> %s (gpu=%s)",
            self.settings.interval_s,
            self.settings.status_path,
            self.gpu.name() or "none",
        )
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - loop must survive
                LOG.warning("heartbeat: tick failed: %s", exc)
            self._stop.wait(max(1.0, self.settings.interval_s))

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self.run_forever, name="heartbeat", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        self.gpu.close()

    def last(self) -> dict[str, Any] | None:
        with self._lock:
            return dict(self._last_snapshot) if self._last_snapshot else None


# ---------------------------------------------------------------------------
# Mapping a snapshot onto public.gateway_status
# ---------------------------------------------------------------------------

STATUS_COLUMNS: tuple[str, ...] = (
    "ts",
    "host",
    "gateway_version",
    "status",
    "proxy_up",
    "gateway_up",
    "inference_provider",
    "inference_fp16",
    "inference_ready",
    "degraded",
    "fallback_reason",
    "model_version",
    "queue_depth",
    "p50_ms",
    "p95_ms",
    "p99_ms",
    "scans_total",
    "blocks_total",
    "flags_total",
    "partial_scan_count",
    "failed_count",
    "gpu_name",
    "gpu_index",
    "gpu_util_pct",
    "gpu_mem_used_mb",
    "gpu_mem_total_mb",
    "gpu_temp_c",
    "gpu_power_w",
    "gpu_power_limit_w",
    "gpu_clock_sm_mhz",
    "gpu_clock_mem_mhz",
    "gpu_throttle_reasons",
    "audit_queue_depth",
    "audit_last_hash",
    "sync_pending",
    "spool_size",
    "sync_lag_ms",
)


def status_row(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Project a heartbeat snapshot onto the ``gateway_status`` columns."""
    row: dict[str, Any] = {column: snapshot.get(column) for column in STATUS_COLUMNS}
    row["host"] = str(snapshot.get("host") or "")
    row["status"] = str(snapshot.get("status") or "ok")
    row["gpu_throttle_reasons"] = list(snapshot.get("gpu_throttle_reasons") or [])
    row["details"] = {
        "errors": list(snapshot.get("errors") or []),
        "proxy_healthy": bool(snapshot.get("proxy_healthy", True)),
        "proxy_detail": snapshot.get("proxy_detail"),
        "queue_max": snapshot.get("queue_max"),
        "audit_records": snapshot.get("audit_records"),
        "sync_last_error": snapshot.get("sync_last_error"),
        "gpu_error": snapshot.get("gpu_error"),
        "windows_total": snapshot.get("windows_total"),
        "backpressure_total": snapshot.get("backpressure_total"),
        "timeouts_total": snapshot.get("timeouts_total"),
    }
    if not row["audit_last_hash"]:
        row["audit_last_hash"] = None
    return row


class RestStatusSink:
    """Push heartbeat snapshots to ``gateway_status`` through PostgREST."""

    def __init__(self, url: str, key: str) -> None:
        from shared.supabase_rest import RestClient

        self.client = RestClient(url, key)

    def push_status(self, row: dict[str, Any]) -> None:
        self.client.upsert("gateway_status", [status_row(row)])

    def close(self) -> None:
        self.client.close()


def main(argv: list[str] | None = None) -> int:
    """``python -m gateway.heartbeat --once`` prints one snapshot and exits."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Gateway heartbeat / GPU telemetry.")
    parser.add_argument("--once", action="store_true", help="collect one snapshot and print it")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--no-gpu", action="store_true", help="skip NVML entirely")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s %(message)s")
    from gateway.config import load_config

    settings = HeartbeatSettings.from_gateway_config(load_config(args.config))
    gpu = GpuReader(settings.gpu_index)
    if args.no_gpu:
        gpu = GpuReader.__new__(GpuReader)
        gpu.index = settings.gpu_index
        gpu._nvml = None
        gpu._handle = None
        gpu._init_error = "disabled with --no-gpu"
    snapshot = build_snapshot(settings, HeartbeatSource(), gpu)
    gpu.close()
    print(json.dumps(snapshot, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
