"""Zero-PII DPDP audit writer: logs masked tokens & entity counts locally and to Supabase."""

from __future__ import annotations

import json
import logging
import os
import queue
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from shared.supabase_rest import RestClient, RestError
from dpdp_gateway.schemas import DPDPEventPayload

logger = logging.getLogger("dpdp_gateway.audit")

DEFAULT_EVENTS_PATH = Path("data/dpdp/events.jsonl")
DEFAULT_USERS_YAML = Path("config/users.yaml")


class _UsersMap:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or Path(os.getenv("USERS_YAML_PATH", str(DEFAULT_USERS_YAML)))
        self._mtime: float | None = None
        self._map: dict[str, str] = {}
        self._lock = threading.Lock()

    def lookup(self, ip: str) -> str | None:
        with self._lock:
            if not self.path.is_file():
                return None
            mtime = self.path.stat().st_mtime
            if mtime != self._mtime:
                try:
                    raw = yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}
                    src = raw.get("users", raw) if isinstance(raw.get("users"), dict) else raw
                    if isinstance(src, dict):
                        self._map = {
                            str(k).strip(): (v["name"] if isinstance(v, dict) else str(v))
                            for k, v in src.items()
                            if v is not None
                        }
                    else:
                        self._map = {}
                    self._mtime = mtime
                except Exception:
                    self._map = {}
            return self._map.get(ip)


class DPDPAuditLogger:
    """Appends non-PII DPDP events to JSONL and asynchronously pushes to Supabase dpdp_events."""

    def __init__(
        self,
        *,
        events_path: Path | str | None = None,
        users_path: Path | str | None = None,
        supabase_url: str = "",
        supabase_key: str = "",
    ) -> None:
        self.events_path = Path(events_path) if events_path else DEFAULT_EVENTS_PATH
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self._users = _UsersMap(Path(users_path) if users_path else None)
        self._write_lock = threading.Lock()
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=2000)
        self._stop = threading.Event()
        self._client: RestClient | None = (
            RestClient(supabase_url.strip(), supabase_key.strip(), timeout=5.0)
            if (supabase_url.strip() and supabase_key.strip())
            else None
        )
        self._thread: threading.Thread | None = None
        if self._client is not None:
            self._thread = threading.Thread(target=self._push_loop, name="dpdp-audit-push", daemon=True)
            self._thread.start()

    def log(self, event: DPDPEventPayload) -> dict[str, Any]:
        ts = event.ts or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        user = event.user or self._users.lookup(event.client_ip)
        row: Dict[str, Any] = {
            "request_id": event.request_id,
            "ts": ts,
            "client_ip": event.client_ip,
            "user": user,
            "host": event.host,
            "site": event.site,
            "kind": event.kind,
            "file_name": event.file_name,
            "entity_counts": dict(event.entity_counts),
            "findings": [item.model_dump() for item in event.findings],
            "masked_text": (event.masked_text[:4000] if event.masked_text else None),
            "synthetic_text": (event.synthetic_text[:4000] if event.synthetic_text else None),
            "reason": (event.reason or "")[:1000],
            "outcome": event.outcome,
            "mask_mode": event.mask_mode,
            "stage": event.stage or "dpdp_scan",
            "parent_request_id": event.parent_request_id,
            "pi_request_id": event.pi_request_id,
            "pi_verdict": event.pi_verdict,
            "pi_reason": (event.pi_reason[:1000] if event.pi_reason else None),
            "latency_ms": round(float(event.latency_ms), 2),
        }

        with self._write_lock:
            with self.events_path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

        if self._client is not None:
            try:
                self._queue.put_nowait(row)
            except queue.Full:
                logger.warning("DPDP audit push queue full; event kept in local JSONL only")

        return row

    def _push_loop(self) -> None:
        assert self._client is not None
        while not self._stop.is_set():
            try:
                first = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            batch = [first]
            while len(batch) < 25:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                self._client.upsert("dpdp_events", batch, on_conflict="request_id")
            except RestError as exc:
                logger.warning("Failed pushing DPDP audit batch to Supabase: %s", exc)

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._client is not None:
            self._client.close()
