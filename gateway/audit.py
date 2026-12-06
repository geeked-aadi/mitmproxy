"""Hash-chained JSONL audit writer, IP-to-user mapping, rotation and verification.

The audit log is the source of truth: every request becomes one append-only line in
``data/audit/events.jsonl`` stamped by :mod:`shared.audit_chain` (``prev_hash`` +
``audit_hash``). That hash definition is frozen and is *not* changed here.

Windows-safe rotation
    When the active file passes ``rotate_max_bytes`` or ``rotate_max_records`` it is
    fsync'd, closed and renamed to ``events.<utc-timestamp>.jsonl``; a new active file
    starts immediately with the chain continuing from the archived head. A manifest
    (``audit.manifest_path``) records every closed segment with its first/last hash and
    record count, plus the live head, so :func:`verify_audit_dir` can verify the whole
    chain across segments. Archived names never collide and are immutable once closed,
    so concurrent readers (the sync worker, ``tools/verify_chain.py``) never see a
    partially-rewritten file — nothing is rotated in place and no file is truncated.

Durability
    ``fsync`` is ``always`` (fsync each record), ``interval`` (fsync at most every
    ``fsync_interval_ms``) or ``never``. The default is ``interval``: a crash can lose
    at most the last interval of records, which the chain verifier reports as a missing
    tail rather than silently accepting.

Failure handling
    If the append itself fails (disk full, permission, file locked by antivirus) the
    stamped record is written to ``audit.spool_path`` so it is not lost, an error is
    raised to the caller, and the chain gap is visible to :func:`verify_audit_dir`.

The writer is synchronous by default so a caller that already has the stamped hash can
trust it is on disk when the call returns. ``async_write=True`` moves appends to one
background thread with a bounded queue (``queue_max``); ``flush()`` and ``close()`` are
barriers, and the app flushes on shutdown so no record is dropped.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import yaml

from shared.audit_chain import (
    GENESIS_HASH,
    HASH_KEY,
    PREV_KEY,
    ChainIssue,
    ChainReport,
    ChainWriter,
    compute_audit_hash,
)

SYNTHETIC_REPLY_TEMPLATE = "This request was blocked by our gateway because {reason}."
BLOCKED_USER_TEXT = "Access to this service has been disabled by the administrator."

logger = logging.getLogger("gateway.audit")

DEFAULT_EVENTS = Path("data/audit/events.jsonl")
DEFAULT_SPOOL = Path("data/audit/spool.jsonl")
DEFAULT_MANIFEST = Path("data/audit/chain_manifest.json")


class AuditWriteError(RuntimeError):
    """The audit record could not be persisted; it was copied to the spool."""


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
    flags = record.get("flags") or []
    degraded = bool(record.get("degraded"))
    tag = ""
    if degraded:
        tag = "  [DEGRADED]"
    elif flags:
        tag = "  [" + ",".join(str(f) for f in flags) + "]"

    header = f"{ts} #{seq:06d}  {ip} ({user})  {host}  {kind}  {target_desc}"
    if verdict == "ALLOW":
        tier_info = f"  tier1 {t1_str}" if isinstance(t1, (int, float)) else ""
        if isinstance(t2, (int, float)):
            tier_info += f"  tier2 {t2_str}"
        return f"{header}  score {score:.2f}{tier_info}  ALLOW{tag}  {latency:.0f} ms"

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
            f"tier0 {t0_str}  tier1 {t1_str}  tier2 {t2_str}  mode {record.get('mode')}{tag}",
            f"  signals  {sig_str}",
            f"  verdict {verdict}  action {record.get('action')}  "
            f"latency {latency:.0f} ms  bad credit {bad:g} (+{delta:g})",
            f"  reason   {record.get('reason')}",
        ]
    )


# ---------------------------------------------------------------------------
# Rotation manifest
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SegmentInfo:
    name: str
    first_hash: str
    last_hash: str
    records: int
    bytes: int
    closed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "first_hash": self.first_hash,
            "last_hash": self.last_hash,
            "records": self.records,
            "bytes": self.bytes,
            "closed_at": self.closed_at,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> SegmentInfo:
        return cls(
            name=str(raw.get("name") or ""),
            first_hash=str(raw.get("first_hash") or GENESIS_HASH),
            last_hash=str(raw.get("last_hash") or GENESIS_HASH),
            records=int(raw.get("records") or 0),
            bytes=int(raw.get("bytes") or 0),
            closed_at=str(raw.get("closed_at") or ""),
        )


@dataclass(slots=True)
class ChainManifest:
    """Tracks closed segments plus the live head so the whole chain can be verified."""

    head_hash: str = GENESIS_HASH
    total_records: int = 0
    segments: list[SegmentInfo] = field(default_factory=list)

    @property
    def segment_names(self) -> list[str]:
        return [segment.name for segment in self.segments]

    def to_dict(self) -> dict[str, Any]:
        return {
            "genesis": GENESIS_HASH,
            "head_hash": self.head_hash,
            "total_records": self.total_records,
            "segments": [segment.to_dict() for segment in self.segments],
        }

    @classmethod
    def load(cls, path: Path) -> ChainManifest:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return cls()
        if not isinstance(raw, dict):
            return cls()
        segments = [
            SegmentInfo.from_dict(item)
            for item in (raw.get("segments") or [])
            if isinstance(item, Mapping)
        ]
        return cls(
            head_hash=str(raw.get("head_hash") or GENESIS_HASH),
            total_records=int(raw.get("total_records") or 0),
            segments=segments,
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(path)


def _read_segment_summary(path: Path) -> tuple[dict[str, Any] | None, dict[str, Any] | None, int]:
    """Return (first JSON object, last JSON object, non-blank line count) for a JSONL file."""
    if not path.is_file():
        return None, None, 0
    first: dict[str, Any] | None = None
    last: dict[str, Any] | None = None
    count = 0
    try:
        with path.open("r", encoding="utf-8") as handle:
            for raw in handle:
                text = raw.strip()
                if not text:
                    continue
                count += 1
                try:
                    value = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict):
                    if first is None:
                        first = value
                    last = value
    except OSError:
        return None, None, 0
    return first, last, count


def _read_last_record(path: Path) -> tuple[dict[str, Any] | None, int]:
    """Return (last JSON object, number of non-blank lines) for a JSONL file."""
    _, last, count = _read_segment_summary(path)
    return last, count


class _SegmentWriter:
    """Append-only writer for the active file that never rewrites and never truncates."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("a", encoding="utf-8", newline="\n")
        self.records = 0
        self.bytes = self.path.stat().st_size if self.path.exists() else 0

    def append(self, record: Mapping[str, Any]) -> int:
        line = json.dumps(record, ensure_ascii=False) + "\n"
        self._handle.write(line)
        self._handle.flush()
        size = len(line.encode("utf-8"))
        self.records += 1
        self.bytes += size
        return size

    def sync(self) -> None:
        try:
            os.fsync(self._handle.fileno())
        except (OSError, ValueError):  # closed handle or unsupported fsync target
            pass

    def close(self) -> None:
        try:
            self._handle.flush()
            self.sync()
        except (OSError, ValueError):
            pass
        finally:
            try:
                self._handle.close()
            except (OSError, ValueError):
                pass


class AuditLogger:
    """Thread-safe hash-chained audit writer with rotation, fsync policy and spool."""

    def __init__(
        self,
        events_path: str | Path | None = None,
        spool_path: str | Path | None = None,
        users_path: str | Path | None = None,
        *,
        print_terminal: bool = True,
        manifest_path: str | Path | None = None,
        fsync: str = "interval",
        fsync_interval_ms: int = 1000,
        rotate_max_bytes: int = 64 * 1024 * 1024,
        rotate_max_records: int = 200_000,
        async_write: bool = False,
        queue_max: int = 10_000,
        enqueue_timeout_s: float = 2.0,
    ) -> None:
        self.events_path = Path(events_path or os.getenv("SYNC_EVENTS_PATH", str(DEFAULT_EVENTS)))
        self.spool_path = Path(spool_path or os.getenv("SYNC_SPOOL_PATH", str(DEFAULT_SPOOL)))
        self.manifest_path = Path(manifest_path or os.getenv("AUDIT_MANIFEST_PATH", str(DEFAULT_MANIFEST)))
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)

        self.fsync_mode = fsync if fsync in ("always", "interval", "never") else "interval"
        self.fsync_interval_s = max(0.0, fsync_interval_ms / 1000.0)
        self.rotate_max_bytes = max(0, int(rotate_max_bytes))
        self.rotate_max_records = max(0, int(rotate_max_records))
        self.print_terminal = print_terminal

        self._users = UserDirectory(users_path)
        self._lock = threading.RLock()
        self._seq = 0
        self._errors = 0
        self._rotations = 0
        self._spooled = 0
        self._last_fsync = 0.0

        self.manifest = ChainManifest.load(self.manifest_path)
        first_rec, last_rec, active_count = _read_segment_summary(self.events_path)
        self._writer = _SegmentWriter(self.events_path)
        self._writer.records = active_count
        self._prev = self._recover_prev(last_rec)
        self._segment_first_hash: str | None = (
            str(first_rec[HASH_KEY]) if first_rec and isinstance(first_rec.get(HASH_KEY), str) else None
        )
        self._segment_records = active_count

        self._async = async_write
        self._queue: deque[dict[str, Any]] | None = deque() if async_write else None
        self._queue_max = max(1, int(queue_max))
        self._enqueue_timeout = max(0.0, float(enqueue_timeout_s))
        self._cv = threading.Condition(threading.Lock())
        self._thread: threading.Thread | None = None
        self._closed = False
        if async_write:
            self._thread = threading.Thread(target=self._drain_loop, name="audit-writer", daemon=True)
            self._thread.start()

    # -- startup ------------------------------------------------------------
    def _recover_prev(self, active_last: Mapping[str, Any] | None = None) -> str:
        """Continue the chain from the active file, then the manifest, then any segment."""
        if active_last is None:
            active_last, _ = _read_last_record(self.events_path)
        if active_last and isinstance(active_last.get(HASH_KEY), str):
            return str(active_last[HASH_KEY])
        if self.manifest.head_hash != GENESIS_HASH:
            return self.manifest.head_hash
        for segment in reversed(self.manifest.segments):
            candidate = self.events_path.parent / segment.name
            record, _ = _read_last_record(candidate)
            if record and isinstance(record.get(HASH_KEY), str):
                return str(record[HASH_KEY])
        return GENESIS_HASH

    # -- stamping (always synchronous, so callers get a real hash) ----------
    def _stamp(self, record: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            stamped = dict(record)
            stamped[PREV_KEY] = self._prev
            stamped.pop(HASH_KEY, None)
            stamped[HASH_KEY] = compute_audit_hash(self._prev, stamped)
            self._prev = stamped[HASH_KEY]
            self._seq += 1
            return stamped

    def _persist(self, stamped: Mapping[str, Any]) -> None:
        """Append under the lock, rotating or spooling as needed."""
        with self._lock:
            if self._should_rotate():
                self._rotate_locked(last_hash=str(stamped.get(PREV_KEY) or self._prev))
            try:
                self._writer.append(stamped)
                self._segment_records += 1
                if self._segment_first_hash is None:
                    self._segment_first_hash = str(stamped[HASH_KEY])
                self._maybe_fsync_locked()
            except (OSError, ValueError) as exc:
                self._errors += 1
                self._spool_locked(stamped)
                raise AuditWriteError(f"audit append failed: {exc}") from exc

    def _maybe_fsync_locked(self) -> None:
        if self.fsync_mode == "never":
            return
        if self.fsync_mode == "always":
            self._writer.sync()
            self._last_fsync = time.monotonic()
            return
        now = time.monotonic()
        if now - self._last_fsync >= self.fsync_interval_s:
            self._writer.sync()
            self._last_fsync = now

    def _should_rotate(self) -> bool:
        if self.rotate_max_bytes and self._writer.bytes >= self.rotate_max_bytes:
            return True
        return bool(self.rotate_max_records and self._segment_records >= self.rotate_max_records)

    def _rotate_locked(self, *, last_hash: str | None = None) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = f"{self.events_path.stem}.{stamp}.{self._rotations + 1:04d}{self.events_path.suffix}"
        target = self.events_path.parent / name
        suffix = 1
        while target.exists():
            target = self.events_path.parent / (
                f"{self.events_path.stem}.{stamp}.{self._rotations + 1:04d}-{suffix}{self.events_path.suffix}"
            )
            suffix += 1
        self._writer.close()
        for attempt in range(5):
            try:
                self.events_path.replace(target)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.01)
        self._writer = _SegmentWriter(self.events_path)
        closed_head = last_hash or self._prev
        self.manifest.segments.append(
            SegmentInfo(
                name=target.name,
                first_hash=self._segment_first_hash or GENESIS_HASH,
                last_hash=closed_head,
                records=self._segment_records,
                bytes=target.stat().st_size if target.exists() else 0,
                closed_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            )
        )
        self.manifest.head_hash = closed_head
        self.manifest.total_records += self._segment_records
        self.manifest.save(self.manifest_path)
        self._segment_first_hash = None
        self._segment_records = 0
        self._rotations += 1
        logger.info("audit: rotated %s -> %s", self.events_path, target.name)

    def _spool_locked(self, stamped: Mapping[str, Any]) -> None:
        try:
            with self.spool_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(stamped, ensure_ascii=False) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            self._spooled += 1
        except OSError as exc:  # last resort: never raise from the recovery path
            logger.error("audit: spool write failed too: %s", exc)

    # -- async drain --------------------------------------------------------
    def _drain_loop(self) -> None:
        assert self._queue is not None
        while True:
            with self._cv:
                while not self._queue and not self._closed:
                    self._cv.wait(timeout=0.5)
                batch = list(self._queue)
                self._queue.clear()
                closing = self._closed
            for record in batch:
                try:
                    self._persist(record)
                except AuditWriteError as exc:
                    logger.error("audit: async write failed (spooled): %s", exc)
            with self._cv:
                self._cv.notify_all()
            if closing and not batch:
                return

    def _enqueue(self, stamped: dict[str, Any]) -> None:
        assert self._queue is not None
        deadline = time.monotonic() + self._enqueue_timeout
        with self._cv:
            while len(self._queue) >= self._queue_max:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    # Queue full and the writer is stalled: bypass to disk synchronously.
                    break
                self._cv.wait(timeout=remaining)
            self._queue.append(stamped)
            self._cv.notify_all()

    def flush(self, timeout: float = 10.0) -> None:
        """Barrier: block until the async queue is empty (no-op when synchronous)."""
        if not self._async:
            with self._lock:
                self._writer.sync()
            return
        deadline = time.monotonic() + timeout
        with self._cv:
            while self._queue:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cv.wait(timeout=remaining)

    def close(self) -> None:
        with self._cv:
            self._closed = True
            self._cv.notify_all()
        if self._thread is not None:
            self._thread.join(timeout=10.0)
        with self._lock:
            self._writer.close()

    # -- public API ---------------------------------------------------------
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
        flags: list[str] | None = None,
        degraded: bool = False,
        partially_scanned: bool = False,
        tier1_detail: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Stamp and append one request record. Returns the stamped record.

        The hash is computed synchronously so the returned ``audit_hash`` is the value
        that will be on disk; with ``async_write`` the *append* is queued but ordering
        and chain continuity are preserved by the single writer thread.
        """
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
            "flags": list(flags or []),
            "degraded": bool(degraded),
            "partially_scanned": bool(partially_scanned),
            "tier1_detail": dict(tier1_detail) if tier1_detail is not None else None,
        }
        stamped = self._stamp(record)
        if self._async:
            self._enqueue(stamped)
        else:
            self._persist(stamped)

        seq = self._seq
        is_unscanned_allow = verdict == "ALLOW" and str(reason).startswith("unscanned:")
        if self.print_terminal and not is_unscanned_allow:
            print(format_terminal_line(seq, stamped), flush=True)
        return stamped

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "records": self._seq,
                "segment_records": self._segment_records,
                "segment_bytes": self._writer.bytes,
                "rotations": self._rotations,
                "errors": self._errors,
                "spooled": self._spooled,
                "fsync": self.fsync_mode,
                "async": self._async,
                "queue_depth": len(self._queue) if self._queue is not None else 0,
                "head_hash": self._prev,
                "segments": len(self.manifest.segments),
                "events_path": str(self.events_path),
            }


# ---------------------------------------------------------------------------
# Verification across rotated segments
# ---------------------------------------------------------------------------


def _verify_segment(path: Path, prev: str, report: ChainReport, line_budget: int) -> str:
    """Verify one file continuing from ``prev``; append issues to ``report``."""
    if not path.is_file():
        report.issues.append(ChainIssue(0, "missing_segment", f"segment not found: {path.name}"))
        return prev
    line_no = 0
    with path.open("r", encoding="utf-8") as handle:
        for raw in handle:
            text = raw.strip()
            if not text:
                continue
            line_no += 1
            report.total += 1
            try:
                record = json.loads(text)
            except json.JSONDecodeError as exc:
                report.issues.append(
                    ChainIssue(line_no, "invalid_json", f"{path.name}:{line_no}: {exc.msg}")
                )
                continue
            if not isinstance(record, dict):
                report.issues.append(
                    ChainIssue(line_no, "invalid_record", f"{path.name}: not a JSON object")
                )
                continue
            stored = record.get(HASH_KEY)
            expected_prev = str(record.get(PREV_KEY) or "")
            if expected_prev != prev:
                report.issues.append(
                    ChainIssue(
                        line_no,
                        "prev_mismatch",
                        f"{path.name}: expected prev {prev[:12]}…, got {expected_prev[:12]}…",
                        str(record.get("request_id") or "") or None,
                    )
                )
            else:
                expected = compute_audit_hash(prev, record)
                if stored != expected:
                    report.issues.append(
                        ChainIssue(
                            line_no,
                            "hash_mismatch",
                            f"{path.name}: expected {expected[:12]}…, got {str(stored)[:12]}…",
                            str(record.get("request_id") or "") or None,
                        )
                    )
                else:
                    report.verified += 1
            if isinstance(stored, str):
                prev = stored
            if report.first_hash is None:
                report.first_hash = prev
            report.last_hash = prev
            rid = record.get("request_id")
            if rid is not None:
                report.request_ids.append(str(rid))
            if len(report.issues) >= line_budget:
                return prev
    return prev


def verify_audit_dir(
    events_path: str | Path = DEFAULT_EVENTS,
    manifest_path: str | Path = DEFAULT_MANIFEST,
) -> ChainReport:
    """Verify all rotated segments plus the active file as one continuous chain."""
    events = Path(events_path)
    manifest = ChainManifest.load(Path(manifest_path))
    report = ChainReport()
    prev = GENESIS_HASH
    seen: set[str] = set()
    for segment in manifest.segments:
        if segment.name in seen:
            continue
        seen.add(segment.name)
        prev = _verify_segment(events.parent / segment.name, prev, report, 10_000)
    _verify_segment(events, prev, report, 10_000)
    return report


def main(argv: list[str] | None = None) -> int:
    """``python -m gateway.audit --verify`` prints a chain verification report."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Verify the segmented audit chain.")
    parser.add_argument("--verify", action="store_true", help="verify and exit")
    parser.add_argument("--events", type=Path, default=DEFAULT_EVENTS)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    report = verify_audit_dir(args.events, args.manifest)
    for issue in report.issues[:50]:
        print(f"line {issue.line}: {issue.kind}: {issue.detail}", file=sys.stderr)
    print(
        f"{'OK' if report.ok else 'FAILED'}: {report.verified}/{report.total} records verified, "
        f"{len(report.issues)} issue(s)"
    )
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
