"""Backend bridge: one GPU-backed ONNX session behind the classifier API.

``DebertaOnnxClassifier`` was written to own its ONNX session. The server edition
needs a *single* process-wide session shared by Tier 1 and Tier 2, running on CUDA
with a CPU fallback. :class:`OnnxBackend` adapts
:class:`gateway.inference.service.InferenceService` to the small synchronous
surface the classifier needs, without changing the classifier's scoring, caching
or tokenisation logic.

Everything here is synchronous. The service exposes ``score_batch_sync`` which
blocks on plain ``concurrent.futures`` futures, so this never touches an event
loop — that is what makes it safe to call from inside ``DetectionEngine.scan``
(the async scan calls the sync ``extract_flagged_excerpt`` helper).
"""

from __future__ import annotations

import threading
from typing import Any

TOKEN_CACHE_MAX = 4096


class OnnxBackend:
    """Synchronous facade over :class:`InferenceService` for the detector."""

    def __init__(self, service: Any, tokenizer: Any | None = None) -> None:
        self.service = service
        self._tokenizer = tokenizer if tokenizer is not None else getattr(service.holder, "tokenizer", None)
        self._cache: dict[str, list[int]] = {}
        self._cache_lock = threading.Lock()

    # -- tokenizer surface --------------------------------------------------
    @property
    def is_loaded(self) -> bool:
        return bool(self.service.ready())

    @property
    def max_seq_len(self) -> int:
        return int(self.service.info().get("max_seq_len", 512))

    def _ensure_tokenizer(self) -> Any:
        if self._tokenizer is None:
            self._tokenizer = getattr(self.service.holder, "tokenizer", None)
        return self._tokenizer

    def token_to_id(self, token: str) -> int | None:
        tokenizer = self._ensure_tokenizer()
        if tokenizer is None:
            return None
        try:
            value = tokenizer.token_to_id(token)
        except Exception:  # noqa: BLE001 - optional tokenizer
            return None
        return int(value) if isinstance(value, int) and value >= 0 else None

    def encode(self, text: str) -> list[int]:
        stripped = (text or "").strip()
        if not stripped:
            return []
        with self._cache_lock:
            cached = self._cache.get(stripped)
        if cached is not None:
            return list(cached)
        tokenizer = self._ensure_tokenizer()
        if tokenizer is None:
            # Deterministic fallback: without a tokenizer there are no token ids
            # to score, so report none and let the detector use its lexical path.
            return []
        try:
            ids = list(tokenizer.encode(stripped, add_special_tokens=False).ids)
        except Exception:  # noqa: BLE001
            return []
        with self._cache_lock:
            if len(self._cache) >= TOKEN_CACHE_MAX:
                self._cache.clear()
            self._cache[stripped] = ids
        return list(ids)

    def decode(self, ids: list[int]) -> str:
        tokenizer = self._ensure_tokenizer()
        if tokenizer is None:
            return ""
        try:
            return str(tokenizer.decode(list(ids)))
        except Exception:  # noqa: BLE001
            return ""

    def count_tokens(self, text: str) -> int:
        return len(self.encode(text))

    # -- scoring ------------------------------------------------------------
    def score_windows(
        self,
        token_id_lists: list[list[int]],
        *,
        priority: int = 0,
        timeout_s: float | None = None,
    ) -> list[float]:
        """Score CLS/SEP-wrapped windows synchronously, in input order."""
        if not token_id_lists:
            return []
        return list(self.service.score_batch_sync(token_id_lists, priority=priority, timeout_s=timeout_s))

    def close(self) -> None:
        # The service owns the session and its lifecycle; nothing per-backend to free.
        return None
