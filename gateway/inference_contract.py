"""InferenceService consumer contract (provided by Agent B) and local ONNX adapter."""

from __future__ import annotations

import asyncio
from typing import Any, Protocol, runtime_checkable


class InferenceUnavailable(RuntimeError):
    """Raised when the inference backend is not ready, timed out, or failed."""


@runtime_checkable
class InferenceService(Protocol):
    """Contract between Agent B's GPU inference worker and Agent C's detection engine."""

    def ready(self) -> bool:
        """Return True once the model is loaded and warmed up."""
        ...

    def info(self) -> dict[str, Any]:
        """Return {'provider': 'cuda'|'cpu', 'fp16': bool, 'model_version': str, 'max_batch': int}."""
        ...

    async def score_batch(
        self,
        token_id_lists: list[list[int]],
        priority: int = 0,
        timeout_s: float | None = None,
    ) -> list[float]:
        """Score pre-tokenized sequences (each <= 512 tokens including [CLS]/[SEP])."""
        ...

    def stats(self) -> dict[str, Any]:
        """Return inference telemetry/counters."""
        ...
