"""Server Edition entrypoint: build the GPU inference stack and serve the gateway.

Run
    python -m gateway.serve                      # uses gateway.yaml / $GATEWAY_CONFIG
    python -m gateway.serve --config path.yaml
    python -m gateway.serve --check              # validate config and exit

What it wires, in order, so there is exactly one ONNX session in the process:

    gateway.yaml ──> GatewayConfig (strict validation)
                       │
                       ├─> EngineHolder            (session, provider, fp16, fallback)
                       │      └─> InferenceService (batching worker thread)
                       │             └─> OnnxBackend ─> BackendClassifier
                       │                                      │
                       └─> DetectionConfig ─> DetectionEngine ┘ (Tier 0/1/2 + policy)
                                                    │
                                    GatewayRuntime ─┴─> FastAPI app

The heartbeat runs beside the app in its own thread and shares the same runtime, so
the panel sees live inference, audit and GPU state without the request path paying
for telemetry. ``SIGINT``/``SIGTERM`` flush the audit chain and stop the worker.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

LOG = logging.getLogger("gateway.serve")


def build_runtime(config: Any) -> tuple[Any, Any]:
    """Build (GatewayRuntime, InferenceService) from a validated GatewayConfig."""
    from gateway.app import GatewayRuntime
    from gateway.detection import DetectionEngine
    from gateway.detection_config import load_detection_config
    from gateway.inference.backend import OnnxBackend
    from gateway.inference.classifier import BackendClassifier
    from gateway.inference.engine import EngineHolder
    from gateway.inference.service import InferenceService

    holder = EngineHolder(config.inference)
    inference = InferenceService(config.inference, holder=holder, max_batch=config.inference.max_batch)
    backend = OnnxBackend(inference)
    classifier = BackendClassifier(
        backend,
        model_dir=config.inference.model_path,
        max_batch=config.inference.max_batch,
        cache_max_entries=16384,
    )

    detection_cfg = load_detection_config(config.path)
    engine = DetectionEngine(inference=inference, classifier=classifier, cfg=detection_cfg)
    runtime = GatewayRuntime(config=config, engine=engine)
    return runtime, inference


def build_heartbeat(runtime: Any, config: Any) -> Any:
    """Wire the heartbeat to the live runtime. Returns None when disabled."""
    from gateway.heartbeat import HeartbeatSettings, HeartbeatSource, HeartbeatWriter

    settings = HeartbeatSettings.from_gateway_config(config)
    if not settings.enabled:
        return None

    engine = runtime.engine
    inference = getattr(engine, "inference", None)

    def _sync_status() -> dict[str, Any]:
        path = config.heartbeat.sync_state_file
        spool_file = config.audit.spool_file
        spool_size = spool_file.stat().st_size if spool_file.is_file() else 0
        try:
            import json

            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"spool_size": spool_size}
        if not isinstance(raw, dict):
            return {"spool_size": spool_size}
        return {
            "pending": raw.get("pending") or 0,
            "spool_size": raw.get("spool_size") if raw.get("spool_size") is not None else spool_size,
            "sync_lag_ms": raw.get("sync_lag_ms"),
            "last_error": raw.get("last_error") or "",
        }

    source = HeartbeatSource(
        inference_info=(inference.info if inference is not None and hasattr(inference, "info") else dict),
        inference_stats=(inference.stats if inference is not None and hasattr(inference, "stats") else dict),
        detection_stats=(engine.stats if engine is not None and hasattr(engine, "stats") else dict),
        audit_stats=runtime.audit.stats,
        sync_status=_sync_status,
    )

    from gateway.config import read_secret_value

    sink = None
    url = os.environ.get("SUPABASE_URL", "").strip()
    key = read_secret_value("SUPABASE_SERVICE_KEY", config.secrets.supabase_service_key_file) or read_secret_value(
        "SUPABASE_KEY"
    )
    if url and key:
        try:
            from gateway.heartbeat import RestStatusSink

            sink = RestStatusSink(url, key)
        except Exception as exc:  # noqa: BLE001 - telemetry push is optional
            LOG.warning("heartbeat: status push disabled (%s)", exc)

    return HeartbeatWriter(settings, source, sink=sink)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve the Prompt Injection Gateway (Server Edition).")
    parser.add_argument("--config", type=Path, default=None, help="path to gateway.yaml")
    parser.add_argument("--check", action="store_true", help="validate configuration and exit")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--no-heartbeat", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s %(message)s",
    )

    from gateway.config import ConfigError, config_summary, load_config

    try:
        config = load_config(args.config, required=True)
    except ConfigError as exc:
        LOG.error("configuration error: %s", exc)
        return 2

    LOG.info("configuration: %s", config_summary(config))
    if args.check:
        print("configuration OK")
        return 0

    runtime, inference = build_runtime(config)
    heartbeat = None if args.no_heartbeat else build_heartbeat(runtime, config)

    from gateway.app import create_app

    app = create_app(runtime)

    host = args.host or config.server.host
    port = args.port or config.server.port

    import uvicorn

    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=host,
            port=port,
            log_level="debug" if args.verbose else "info",
            access_log=bool(config.server.access_log),
            timeout_graceful_shutdown=max(1, int(config.server.graceful_shutdown_s)),
        )
    )

    def _handle_signal(signum: int, _frame: Any) -> None:
        LOG.info("signal %s: shutting down", signum)
        server.should_exit = True

    for name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):  # not on the main thread / unsupported
                pass

    # Warm the session before the port opens so /ready is honest from the first probe.
    try:
        inference.start()
    except Exception as exc:  # noqa: BLE001 - serve anyway; /ready reports not-ready
        LOG.error("inference failed to start: %s", exc)

    if heartbeat is not None:
        heartbeat.start()

    try:
        server.run()
    finally:
        if heartbeat is not None:
            heartbeat.stop()
        runtime.close()
        LOG.info("shutdown complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
