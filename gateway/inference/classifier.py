"""Classifier adapter that delegates all scoring to the shared GPU inference service.

``DetectionEngine`` and ``Tier2Recheck`` expect a ``DebertaOnnxClassifier``: they
read ``tokenizer``/``cls_id``/``sep_id``/``max_seq_len`` and call
``score_token_batches``/``score_text``/``extract_flagged_excerpt``.
``DebertaOnnxClassifier`` builds its own ONNX session, which on the server edition
would mean a second 738 MB model (and never the GPU).

:class:`BackendClassifier` subclasses it but **never builds a session**: it loads
only the tokenizer from the model directory and routes every score through an
:class:`gateway.inference.backend.OnnxBackend`, which talks to the one
process-wide batching service. The inherited cache, windowing, drill-down and
excerpt helpers run unchanged; only the execution backend differs.
"""

from __future__ import annotations

import json
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from gateway.deberta import DebertaOnnxClassifier, _resolve_model_dir
from gateway.inference.backend import OnnxBackend
from gateway.inference.base import InferenceUnavailable
from gateway.windowing import WindowTruncationError


class _LruCache:
    """Thread-safe bounded LRU keyed by string (mirrors the classifier's cache)."""

    def __init__(self, max_entries: int = 16384) -> None:
        self.max_entries = max(1, int(max_entries))
        self._data: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> float | None:
        with self._lock:
            value = self._data.get(key)
            if value is None:
                self.misses += 1
                return None
            self._data.move_to_end(key)
            self.hits += 1
            return value

    def put(self, key: str, value: float) -> None:
        with self._lock:
            self._data[key] = value
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)


class BackendClassifier(DebertaOnnxClassifier):
    """Tokenizer + cache facade over a shared :class:`OnnxBackend`."""

    def __init__(
        self,
        backend: OnnxBackend,
        model_dir: str | Path | None = None,
        *,
        max_batch: int = 32,
        cache_max_entries: int = 16384,
    ) -> None:
        # Deliberately no super().__init__(): it would build a second ONNX session.
        self.backend = backend
        self.model_dir = _resolve_model_dir(model_dir)
        self._lock = threading.Lock()
        self._cache: dict[tuple[int, int, str], float] = {}
        self._window_cache = _LruCache(max_entries=cache_max_entries)
        self._session = None
        self._tokenizer = None
        self._input_names: set[str] = set()
        self._injection_idx = 1
        self._cls_id = 1
        self._sep_id = 2
        self._pad_id = 0
        self._max_seq_len = int(getattr(backend, "max_seq_len", 512) or 512)
        self._max_batch = max(1, int(max_batch))
        info = backend.service.info() if getattr(backend, "service", None) is not None else {}
        self._provider = str(info.get("provider", "cpu"))
        self._model_version = str(info.get("model_version", "unknown"))
        self.status = f"DeBERTa-v3 via shared inference ({self._provider})"
        self._load_tokenizer()

    # -- tokenizer-only load ------------------------------------------------
    def _load_tokenizer(self) -> None:
        if self.model_dir is None:
            return
        tok_path = self.model_dir / "tokenizer.json"
        if not tok_path.is_file():
            return
        try:
            from tokenizers import Tokenizer

            cfg_path = self.model_dir / "config.json"
            if cfg_path.is_file():
                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                label2id = cfg.get("label2id") or {}
                if "INJECTION" in label2id:
                    self._injection_idx = int(label2id["INJECTION"])
                self._max_seq_len = min(512, int(cfg.get("max_position_embeddings", 512)))
                if cfg.get("pad_token_id") is not None:
                    self._pad_id = int(cfg["pad_token_id"])

            self._tokenizer = Tokenizer.from_file(str(tok_path))
            for attr, special in (
                ("_cls_id", "[CLS]"),
                ("_sep_id", "[SEP]"),
                ("_pad_id", "[PAD]"),
            ):
                value = self._tokenizer.token_to_id(special)
                if value is not None:
                    setattr(self, attr, int(value))
            self.status = f"DeBERTa-v3 via shared inference ({self._provider})"
        except Exception as exc:  # noqa: BLE001 - tokenizer is required for windows
            self._tokenizer = None
            self.status = f"tokenizer load failed ({type(exc).__name__})"

    # -- properties ---------------------------------------------------------
    @property
    def is_onnx_loaded(self) -> bool:
        return self._tokenizer is not None and bool(self.backend.is_loaded)

    @property
    def tokenizer(self) -> Any:
        return self._tokenizer

    @property
    def cls_id(self) -> int:
        return self._cls_id

    @property
    def sep_id(self) -> int:
        return self._sep_id

    @property
    def max_seq_len(self) -> int:
        return self._max_seq_len

    @property
    def model_version(self) -> str:
        return self._live_info().get("model_version", self._model_version)

    @property
    def provider(self) -> str:
        return self._live_info().get("provider", self._provider)

    def _live_info(self) -> dict[str, Any]:
        """Read the provider/version from the running service.

        The classifier is built before the session is warm, so the values captured
        at construction can say ``cpu``/``unknown`` even though CUDA is active. The
        heartbeat and /ready must never advertise a stale provider.
        """
        service = getattr(self.backend, "service", None)
        if service is None or not hasattr(service, "info"):
            return {}
        try:
            return service.info()
        except Exception:  # noqa: BLE001 - informational only
            return {}

    # -- scoring ------------------------------------------------------------
    def score_token_batches(
        self,
        token_id_lists: list[list[int]],
        *,
        max_batch: int | None = None,
    ) -> list[float]:
        """Score CLS/SEP-wrapped windows through the shared backend, with an LRU cache."""
        if not token_id_lists:
            return []
        for idx, seq in enumerate(token_id_lists):
            if len(seq) > self._max_seq_len:
                raise WindowTruncationError(
                    f"Sequence {idx} has length {len(seq)} > {self._max_seq_len} (truncation is an error)"
                )
        if not self.is_onnx_loaded:
            raise InferenceUnavailable(self.status)

        results: list[float] = [0.0] * len(token_id_lists)
        uncached: list[int] = []
        for i, seq in enumerate(token_id_lists):
            key = f"{self._model_version}:{','.join(str(x) for x in seq)}"
            cached = self._window_cache.get(key)
            if cached is None:
                uncached.append(i)
            else:
                results[i] = cached
        if not uncached:
            return results

        # The backend returns scores in the order submitted, so map back by index.
        batch = [list(token_id_lists[i]) for i in uncached]
        scores = self.backend.score_windows(batch)
        if len(scores) != len(batch):
            raise InferenceUnavailable(
                f"backend returned {len(scores)} scores for {len(batch)} windows"
            )
        for idx, score in zip(uncached, scores, strict=True):
            value = float(score)
            results[idx] = value
            key = f"{self._model_version}:{','.join(str(x) for x in token_id_lists[idx])}"
            self._window_cache.put(key, value)
        return results

    def count_tokens(self, text: str) -> int:
        stripped = (text or "").strip()
        if not stripped:
            return 0
        if self._tokenizer is not None:
            return len(self._tokenizer.encode(stripped, add_special_tokens=False).ids)
        return len(stripped.split())

    def inspect_single_window(self, text: str) -> tuple[list[int], list[float], float]:
        stripped = (text or "").strip()
        if not stripped or self._tokenizer is None:
            return [], [], 0.0
        ids = self._tokenizer.encode(stripped, add_special_tokens=False).ids
        if not ids:
            return [], [], 0.0
        seq = [self._cls_id, *ids[: self._max_seq_len - 2], self._sep_id]
        score = float(self.backend.score_windows([seq])[0])
        return seq, [], score

    def close(self) -> None:
        self.backend.close()


__all__ = ["BackendClassifier"]
