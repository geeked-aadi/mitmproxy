"""Inference service contracts shared by the gateway and the detection engine.

The canonical contract lives in :mod:`gateway.inference_contract` (provided by the
detection side). This module re-exports it so there is exactly one
``InferenceUnavailable`` class identity in the process, and adds the two failure
subclasses the batching service raises. Both subclass
:class:`gateway.inference_contract.InferenceUnavailable`, so a consumer that only
catches the base class still sees them.

``ready() -> bool``
    True only after the model is loaded *and* a warm-up run has completed.
``info() -> dict``
    ``provider`` ("cuda" or "cpu"), ``fp16``, ``model_version``, ``max_batch``,
    plus the server-edition extras (``degraded``, ``fallback_reason``, queue depth).
``score_batch(token_id_lists, priority=0, timeout_s=None) -> list[float]``
    P(INJECTION) per window. Each list must already contain ``[CLS]``/``[SEP]``
    and be at most 512 tokens. Order matches the input.
``stats() -> dict``
    Counters and latency percentiles for the heartbeat.
"""

from __future__ import annotations

from gateway.inference_contract import (
    InferenceService,
    InferenceUnavailable,
)

__all__ = [
    "BackpressureError",
    "InferenceService",
    "InferenceTimeout",
    "InferenceUnavailable",
]


class BackpressureError(InferenceUnavailable):
    """The inference queue is full; the caller should shed or retry."""


class InferenceTimeout(InferenceUnavailable):
    """The call did not complete within its timeout."""
