"""Hash-chained JSONL audit writer, IP-to-user mapping, and terminal log formatting."""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Any, Mapping

import yaml

from shared.audit_chain import ChainWriter

SYNTHETIC_REPLY_TEMPLATE = "This request was blocked by our gateway because {reason}."
BLOCKED_USER_TEXT = "Access to this service has been disabled by the administrator."

logger = logging.getLogger("gateway.audit")


class UserDirectory:
    """Thread-safe IP-to-username resolver backed by config/users.yaml."""

    def __init__(self, path: str | Path | None = None) -> None:
        default_path = Path(os.getenv("USERS_YAML_PATH", "config/users.yaml"))
        self.path = Path(path) if path is not None else default_path
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._mapping: dict[str, str] = {}

    def lookup(self, ip: str) -> str | None:
        with self._lock:
            self._reload_if_needed()
            return self._mapping.get(ip)

    def _reload_if_needed(self) -> None:
        if not self.path.is_file():
            self._mapping = {}
            self._mtime = None
            return
        mtime = self.path.stat().st_mtime
        if self._mtime == mtime:
            return
        loaded = yaml.safe_load(self.path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            self._mapping = {str(k): str(v) for k, v in loaded.items() if v is not None}
        else:
            self._mapping = {}
        self._mtime = mtime


def format_terminal_line(seq: int, record: Mapping[str, Any]) -> str:
    """Format one record for live gateway terminal display (1 line ALLOW, expanded FLAG/BLOCK)."""
    ts = str(record.get("ts", ""))[:19].replace("T", " ")
    ip = str(record.get("client_ip", ""))
    user = record.get("user") or "unmapped"
    host = str(record.get("host", ""))
    kind = str(record.get("kind", "")).upper()
    verdict = str(record.get("verdict", "ALLOW"))
    score = float(record.get("score") or 0.0)
    latency = float(record.get("latency_ms") or 0.0)

    file_meta = record.get("file")
    if isinstance(file_meta, dict):
        size_kb = max(1, round(int(file_meta.get("size") or 0) / 1024))
        sha = str(file_meta.get("sha256") or "")
        sha_short = f"sha256:{sha[:4]}..{sha[-2:]}" if len(sha) >= 6 else ""
        target_desc = f"{file_meta.get('name', 'file')} {size_kb} KB {sha_short}".strip()
    else:
        excerpt = record.get("excerpt") or ""
        target_desc = f"{len(excerpt)} chars" if excerpt else "prompt"

    t1 = record.get("tier1")
    t2 = record.get("tier2")
    t1_str = f"{t1:.2f}" if isinstance(t1, (int, float)) else "-"
    t2_str = f"{t2:.2f}" if isinstance(t2, (int, float)) else "-"

    header = f"{ts} #{seq:06d}  {ip} ({user})  {host}  {kind}  {target_desc}"
    if verdict == "ALLOW":
        tier_info = f"  tier1 {t1_str}" if isinstance(t1, (int, float)) else ""
        if isinstance(t2, (int, float)):
            tier_info += f"  tier2 {t2_str}"
        return f"{header}  score {score:.2f}{tier_info}  ALLOW  {latency:.0f} ms"

    tier0 = record.get("tier0") or {}
    t0_str = (
        f"HIT ({','.join(tier0.get('rules') or [])})"
        if tier0.get("hit")
        else "-"
    )
    sigs = record.get("signals") or []
    sig_str = " | ".join(
        f"{s.get('name')} {round(float(s.get('share', 0.0)) * 100)}%"
        for s in sigs
    )
    bad = float(record.get("bad_credit") or 0.0)
    delta = float(record.get("bad_credit_delta") or 0.0)
    return "\n".join(
        [
            header,
            f"  score {score:.2f}  trust {float(record.get('trust') or 0.0):.1f}  "
            f"tier0 {t0_str}  tier1 {t1_str}  tier2 {t2_str}  mode {record.get('mode')}",
            f"  signals  {sig_str}",
            f"  verdict {verdict}  action {record.get('action')}  "
            f"latency {latency:.0f} ms  bad credit {bad:g} (+{delta:g})",
            f"  reason   {record.get('reason')}",
        ]
    )


class AuditLogger:
    """Thread-safe hash-chained audit writer + terminal logger."""

    def __init__(
        self,
        events_path: str | Path | None = None,
        spool_path: str | Path | None = None,
        users_path: str | Path | None = None,
        *,
        print_terminal: bool = True,
    ) -> None:
        self.events_path = Path(events_path or os.getenv("SYNC_EVENTS_PATH", "data/audit/events.jsonl"))
        self.spool_path = Path(spool_path or os.getenv("SYNC_SPOOL_PATH", "data/audit/spool.jsonl"))
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)
        self._writer = ChainWriter(self.events_path)
        self._users = UserDirectory(users_path)
        self._lock = threading.Lock()
        self._seq = 0
        self.print_terminal = print_terminal

    def log_request(
        self,
        *,
        request_id: str,
        ts: str,
        client_ip: str,
        host: str,
        site: str,
        kind: str,
        file_meta: dict[str, Any] | None,
        mode: str,
        score: float,
        trust: float,
        tier0: dict[str, Any],
        tier1: float | None,
        tier2: float | None,
        signals: list[dict[str, Any]],
        verdict: str,
        action: str,
        latency_ms: float,
        reason: str,
        bad_credit: float,
        bad_credit_delta: float,
        raw_excerpt: str | None = None,
        synthetic_text: str | None = None,
    ) -> dict[str, Any]:
        """Stamp and append one frozen-contract request record to events.jsonl."""
        user = self._users.lookup(client_ip)
        is_flagged = verdict in ("FLAG", "BLOCK")
        excerpt = (raw_excerpt[:240] if raw_excerpt else None) if is_flagged else None
        if verdict == "ALLOW":
            final_synthetic = None
        elif synthetic_text is not None:
            final_synthetic = synthetic_text
        elif action == "synthetic_reply":
            final_synthetic = SYNTHETIC_REPLY_TEMPLATE.format(reason=reason)
        else:
            final_synthetic = None

        record: dict[str, Any] = {
            "request_id": request_id,
            "ts": ts,
            "client_ip": client_ip,
            "user": user,
            "host": host,
            "site": site,
            "kind": kind,
            "file": file_meta,
            "mode": mode,
            "score": score,
            "trust": trust,
            "tier0": tier0,
            "tier1": tier1,
            "tier2": tier2,
            "signals": signals,
            "verdict": verdict,
            "action": action,
            "latency_ms": round(latency_ms, 2),
            "reason": reason,
            "bad_credit": bad_credit,
            "bad_credit_delta": bad_credit_delta,
            "excerpt": excerpt,
            "synthetic_text": final_synthetic,
        }
        with self._lock:
            stamped = self._writer.append(record)
            self._seq += 1
            seq = self._seq
        is_unscanned_allow = verdict == "ALLOW" and str(reason).startswith("unscanned:")
        if self.print_terminal and not is_unscanned_allow:
            print(format_terminal_line(seq, stamped), flush=True)
        return stamped
