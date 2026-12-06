"""Async/sync batching service implementing the InferenceService contract.

Design
    * One :class:`EngineHolder` (one ONNX session) per process.
    * A single worker thread owns the session. Callers submit jobs to a plain
      ``queue.Queue`` and receive a :class:`concurrent.futures.Future`. This is
      deliberately **not** an ``asyncio.Queue``: the classifier's synchronous
      helpers (``extract_flagged_excerpt`` → ``score_text``) are called from
      inside ``DetectionEngine.scan`` while the event loop is running. Waiting on
      the loop from within the loop would deadlock, so the queue and futures are
      loop-agnostic. ``score_batch`` simply awaits ``asyncio.wrap_future``.
    * ``batch_wait_ms`` is a collection window: the worker blocks for the first
      job, then coalesces up to ``max_batch`` more, then sorts by token length so
      padding waste stays low.
    * Priority: lower ``priority`` value is served first (0 = interactive prompt,
      1 = file upload). Within a priority, arrival order is preserved.
    * Timeouts are per call and do not kill the batch; a timed-out future is
      cancelled and its caller gets :class:`InferenceTimeout`.
    * Bounded queue: when full, :class:`BackpressureError` is raised immediately
      so the route can answer 503 instead of piling up latency.

The worker is a plain ``threading.Thread``: no fork-based multiprocessing, no
uvloop, no POSIX-only primitives. ONNX Runtime releases the GIL inside ``run``.
"""

from __future__ import annotations

import asyncio
import logging
import queue
import threading
import time
from concurrent.futures import Future
from dataclasses import dataclass, field
from typing import Any

from gateway.inference.base import (
    BackpressureError,
    InferenceTimeout,
    InferenceUnavailable,
)
from gateway.inference.engine import EngineError, EngineHolder

LOG = logging.getLogger("gateway.inference")


@dataclass(order=False, slots=True)
class _Job:
    token_ids: list[int]
    priority: int
    seq: int
    future: Future

    def __lt__(self, other: _Job) -> bool:
        return (self.priority, self.seq) < (other.priority, other.seq)


@dataclass(slots=True)
class _BatchStats:
    batches: int = 0
    windows: int = 0
    errors: int = 0
    fallbacks: int = 0
    queued_now: int = 0
    max_queue_depth: int = 0
    total_wait_ms: float = 0.0
    total_run_ms: float = 0.0
    latencies_ms: list[float] = field(default_factory=list)
    rejects_backpressure: int = 0
    timeouts: int = 0


class InferenceService:
    """Concrete, thread-backed implementation of the contract."""

    def __init__(self, cfg: Any, *, holder: EngineHolder | None = None, max_batch: int | None = None) -> None:
        self.cfg = cfg
        self.max_batch = max(1, int(max_batch if max_batch is not None else cfg.max_batch))
        self.holder = holder or EngineHolder(cfg)
        self._queue: "queue.PriorityQueue[_Job]" = queue.PriorityQueue(maxsize=max(1, int(cfg.max_queue)))
        self._thread: threading.Thread | None = None
        self._boot_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._state_lock = threading.Lock()
        self._stats = _BatchStats()
        self._seq = 0
        self._seq_lock = threading.Lock()
        self._started_at = 0.0
        self._warm = False
        self._fatal = ""
        self._max_seq_len = 512
        self._provider = "cpu"
        self._fp16 = False
        self._model_version = "unloaded"
        self._call_timeout_default = float(cfg.call_timeout_s)

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        """Load, warm up and start the worker. Blocks the caller until warm."""
        if self._thread is not None:
            return
        self._started_at = time.monotonic()
        self._load_and_warm()
        self._start_worker()

    def start_async(self) -> None:
        """Kick off load/warm-up in a background thread (for app startup hooks)."""
        if self._thread is not None or self._boot_thread is not None:
            return
        self._started_at = time.monotonic()

        def _boot() -> None:
            try:
                self._load_and_warm()
            finally:
                self._start_worker()

        self._boot_thread = threading.Thread(target=_boot, name="inference-boot", daemon=True)
        self._boot_thread.start()

    def _start_worker(self) -> None:
        self._thread = threading.Thread(target=self._worker, name="inference-batch", daemon=True)
        self._thread.start()

    def _load_and_warm(self) -> None:
        try:
            bundle = self.holder.load()
        except EngineError as exc:
            with self._state_lock:
                self._fatal = str(exc)
            LOG.error("inference: model load failed: %s", exc)
            return
        self._provider = bundle.provider
        self._fp16 = bundle.fp16
        self._model_version = bundle.model_version
        self._max_seq_len = bundle.max_seq_len
        try:
            self._warm_up()
            with self._state_lock:
                self._warm = True
        except Exception as exc:  # noqa: BLE001 - warm-up failure means not ready
            with self._state_lock:
                self._fatal = f"warm-up failed: {type(exc).__name__}: {exc}"
            LOG.error("inference: warm-up failed: %s", exc)

    def _warm_up(self) -> None:
        from gateway.inference.engine import synthesize_window_ids

        texts = [text for text in (self.cfg.warmup_texts or []) if text.strip()] or ["hello"]
        ids = [synthesize_window_ids(self.holder.tokenizer, text, self._max_seq_len) for text in texts]
        ids = [seq for seq in ids if seq]
        if not ids:
            ids = [[1, 2]]
        ids.sort(key=len)
        for _ in range(max(1, int(self.cfg.warmup_runs))):
            self.holder.run(ids)
        # After warm-up, fp16 may have been swapped in or we may have degraded.
        self._refresh_bundle_state()

    def stop(self) -> None:
        self._stop.set()
        for thread in (self._boot_thread, self._thread):
            if thread is not None:
                thread.join(timeout=5.0)
        self.holder.close()

    # -- contract -----------------------------------------------------------
    def ready(self) -> bool:
        return self._warm and not self._fatal and self.holder.bundle is not None

    def info(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "provider": self._provider,
                "fp16": self._fp16,
                "model_version": self._model_version,
                "max_batch": self.max_batch,
                "max_seq_len": self._max_seq_len,
                "degraded": self.holder.degraded or bool(self._fatal),
                "fallback_reason": self.holder.fallback_reason or self._fatal,
                "fp16_parity": self.holder.fp16_parity,
                "queue_depth": self._stats.queued_now,
                "queue_max": int(self.cfg.max_queue),
                "ready": self.ready(),
                "warm": self._warm,
                "uptime_s": round(time.monotonic() - self._started_at, 2) if self._started_at else 0.0,
            }

    def stats(self) -> dict[str, Any]:
        with self._state_lock:
            latencies = sorted(self._stats.latencies_ms[-512:])

            def pct(p: float) -> float:
                if not latencies:
                    return 0.0
                idx = min(len(latencies) - 1, max(0, int(round(p * (len(latencies) - 1)))))
                return round(latencies[idx], 2)

            return {
                "batches": self._stats.batches,
                "windows": self._stats.windows,
                "errors": self._stats.errors,
                "fallbacks": self._stats.fallbacks,
                "queue_depth": self._stats.queued_now,
                "max_queue_depth": self._stats.max_queue_depth,
                "avg_batch": round(self._stats.windows / self._stats.batches, 2) if self._stats.batches else 0.0,
                "avg_wait_ms": round(self._stats.total_wait_ms / self._stats.batches, 2) if self._stats.batches else 0.0,
                "avg_run_ms": round(self._stats.total_run_ms / self._stats.batches, 2) if self._stats.batches else 0.0,
                "p50_ms": pct(0.50),
                "p95_ms": pct(0.95),
                "p99_ms": pct(0.99),
                "backpressure": self._stats.rejects_backpressure,
                "timeouts": self._stats.timeouts,
            }

    async def score_batch(
        self,
        token_id_lists: list[list[int]],
        priority: int = 0,
        timeout_s: float | None = None,
    ) -> list[float]:
        if not token_id_lists:
            return []
        self._require_ready()
        timeout = self._call_timeout_default if timeout_s is None else float(timeout_s)
        jobs = [self._submit(ids, int(priority)) for ids in token_id_lists]
        futures = [job.future for job in jobs]
        try:
            results = await asyncio.wait_for(
                asyncio.gather(*(asyncio.wrap_future(f) for f in futures)),
                timeout=timeout,
            )
        except asyncio.TimeoutError as exc:
            for job in jobs:
                job.future.cancel()
            with self._state_lock:
                self._stats.timeouts += 1
            raise InferenceTimeout(f"score_batch timed out after {timeout:.1f}s") from exc
        except BackpressureError:
            for job in jobs:
                job.future.cancel()
            with self._state_lock:
                self._stats.rejects_backpressure += 1
            raise
        except InferenceUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 - worker surfaced an error
            raise InferenceUnavailable(f"inference failed: {exc}") from exc
        return [float(v) for v in results]

    def score_batch_sync(
        self,
        token_id_lists: list[list[int]],
        priority: int = 0,
        timeout_s: float | None = None,
    ) -> list[float]:
        """Blocking variant for the synchronous classifier facade (never touches the loop)."""
        if not token_id_lists:
            return []
        self._require_ready()
        timeout = self._call_timeout_default if timeout_s is None else float(timeout_s)
        jobs = [self._submit(ids, int(priority)) for ids in token_id_lists]
        deadline = time.monotonic() + timeout
        results: list[float] = []
        try:
            for job in jobs:
                remaining = max(0.0, deadline - time.monotonic())
                try:
                    results.append(float(job.future.result(timeout=remaining)))
                except TimeoutError as exc:
                    for pending in jobs:
                        pending.future.cancel()
                    with self._state_lock:
                        self._stats.timeouts += 1
                    raise InferenceTimeout(f"score_batch timed out after {timeout:.1f}s") from exc
        except BackpressureError:
            for pending in jobs:
                pending.future.cancel()
            with self._state_lock:
                self._stats.rejects_backpressure += 1
            raise
        except InferenceUnavailable:
            raise
        return results

    # -- submission ---------------------------------------------------------
    def _require_ready(self) -> None:
        if self.ready():
            return
        if self._fatal:
            raise InferenceUnavailable(self._fatal)
        if self._thread is None and self._boot_thread is None:
            raise InferenceUnavailable("inference service not started")
        raise InferenceUnavailable("inference not ready (warming up)")

    def _submit(self, ids: list[int], priority: int) -> _Job:
        if not ids:
            raise InferenceUnavailable("empty token list")
        if len(ids) > self._max_seq_len:
            raise InferenceUnavailable(
                f"token window has {len(ids)} tokens; max is {self._max_seq_len} (including CLS/SEP)"
            )
        with self._seq_lock:
            self._seq += 1
            seq = self._seq
        job = _Job(token_ids=list(ids), priority=priority, seq=seq, future=Future())
        try:
            self._queue.put_nowait(job)
        except queue.Full:
            job.future.set_exception(BackpressureError("inference queue is full"))
        else:
            with self._state_lock:
                self._stats.queued_now += 1
                self._stats.max_queue_depth = max(self._stats.max_queue_depth, self._stats.queued_now)
        return job

    # -- worker -------------------------------------------------------------
    def _collect(self) -> list[_Job]:
        """Block until at least one job, then coalesce for ``batch_wait_ms``."""
        while not self._stop.is_set():
            try:
                first = self._queue.get(timeout=0.1)
                break
            except queue.Empty:
                continue
        else:
            return []
        jobs = [first]
        deadline = time.monotonic() + max(0.0, float(self.cfg.batch_wait_ms)) / 1000.0
        while len(jobs) < self.max_batch:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                jobs.append(self._queue.get(timeout=remaining))
            except queue.Empty:
                break
        with self._state_lock:
            self._stats.queued_now = max(0, self._stats.queued_now - len(jobs))
        return jobs

    def _worker(self) -> None:
        while not self._stop.is_set():
            jobs = self._collect()
            live = [job for job in jobs if not job.future.cancelled()]
            if not live:
                continue
            # Priority: lower value first, then arrival order.
            live.sort(key=lambda job: (job.priority, job.seq))
            # Length-sorted batching minimises padding; results are mapped back.
            ordered = sorted(live, key=lambda job: len(job.token_ids))
            payload = [job.token_ids for job in ordered]
            wait_started = time.monotonic()
            try:
                scores = self.holder.run(payload)
            except Exception as exc:  # noqa: BLE001 - OOM, device lost, model error
                with self._state_lock:
                    self._stats.errors += 1
                    if self.holder.degraded:
                        self._stats.fallbacks += 1
                    if self.holder.bundle is None:
                        self._fatal = self.holder.load_error or f"inference error: {exc}"
                for job in live:
                    if not job.future.done():
                        job.future.set_exception(InferenceUnavailable(f"inference error: {exc}"))
                self._refresh_bundle_state()
                continue
            run_ms = (time.monotonic() - wait_started) * 1000.0
            for job, score in zip(ordered, scores, strict=True):
                if not job.future.done():
                    job.future.set_result(float(score))
            with self._state_lock:
                self._stats.batches += 1
                self._stats.windows += len(live)
                self._stats.total_run_ms += run_ms
                self._stats.latencies_ms.append(run_ms)
                if len(self._stats.latencies_ms) > 4096:
                    del self._stats.latencies_ms[:2048]
            # A CUDA failure can rebuild the session on CPU inside ``holder.run``.
            # Refresh the advertised provider/fp16 after every batch so /ready and
            # the heartbeat never report a provider the session no longer uses.
            self._refresh_bundle_state()

    def _refresh_bundle_state(self) -> None:
        bundle = self.holder.bundle
        if bundle is None:
            return
        with self._state_lock:
            self._provider = bundle.provider
            self._fp16 = bundle.fp16
            self._max_seq_len = bundle.max_seq_len
