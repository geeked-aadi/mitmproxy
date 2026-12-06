"""Local JSONL spool for proxy events when the local gateway is unreachable."""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from proxy.models import ProxyEvent, utc_now_iso

if TYPE_CHECKING:
    from proxy.gateway_client import GatewayClient

logger = logging.getLogger("proxy.spool")


class ProxyEventSpool:
    """Thread-safe UTF-8 LF-delimited JSONL spool for undelivered ProxyEvent records."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def append(self, event: ProxyEvent, *, reason: str = "gateway_unreachable") -> dict[str, Any]:
        """Append one ProxyEvent to the local spool file with LF line endings."""
        record: dict[str, Any] = {
            **event.model_dump(),
            "queued_at": utc_now_iso(),
            "spool_reason": reason,
            "spool_source": "proxy",
        }
        line = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
                fh.write("\n")
                fh.flush()
        return record

    def read_all(self) -> list[dict[str, Any]]:
        """Read all valid JSON objects currently in the spool file."""
        with self._lock:
            if not self.path.is_file():
                return []
            items: list[dict[str, Any]] = []
            for raw in self.path.read_text(encoding="utf-8").splitlines():
                text = raw.strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    items.append(obj)
            return items

    def count(self) -> int:
        """Return the number of spooled events currently waiting."""
        return len(self.read_all())

    async def flush(self, gateway: GatewayClient) -> int:
        """Replay spooled events to POST /event and retain any that still fail."""
        with self._lock:
            if not self.path.is_file():
                return 0
            raw_lines = [
                ln.strip()
                for ln in self.path.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
        if not raw_lines:
            return 0

        sent = 0
        remaining: list[str] = []
        aborted = False
        for idx, line in enumerate(raw_lines):
            if aborted:
                remaining.append(line)
                continue
            try:
                obj = json.loads(line)
                ev = ProxyEvent(
                    request_id=str(obj["request_id"]),
                    client_ip=str(obj["client_ip"]),
                    host=str(obj["host"]),
                    site=str(obj["site"]),
                    kind=str(obj["kind"]),
                    verdict=obj["verdict"],
                    action=obj["action"],
                    reason=str(obj["reason"]),
                )
            except Exception:
                # Drop malformed records rather than blocking the spool forever.
                continue

            if await gateway.post_event(ev):
                sent += 1
            else:
                remaining.append(line)
                aborted = True
                remaining.extend(raw_lines[idx + 1 :])
                break

        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("w", encoding="utf-8", newline="\n") as fh:
                for line in remaining:
                    fh.write(line)
                    fh.write("\n")
                fh.flush()
        if sent:
            logger.info("Flushed %d spooled proxy events (%d remaining)", sent, len(remaining))
        return sent
