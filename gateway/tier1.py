"""Tier 1 semantic prompt-injection classifier (DeBERTa-v3 ONNX, 400-token windows, 64 overlap)."""

from __future__ import annotations

import time
from typing import Mapping

from gateway.deberta import DebertaOnnxClassifier

TIER1_WINDOW_TOKENS = 400
TIER1_OVERLAP_TOKENS = 64


class Tier1:
    """Coarse-window DeBERTa-v3 ONNX scorer run per extracted segment."""

    def __init__(self, classifier: DebertaOnnxClassifier | None = None) -> None:
        self.classifier = classifier or DebertaOnnxClassifier()
        self.guard_status = self.classifier.status

    def score(
        self,
        text: str,
        *,
        segments: Mapping[str, str] | None = None,
    ) -> tuple[float | None, float]:
        """Score text (or each segment separately) and return (max_score, elapsed_ms)."""
        start = time.perf_counter()
        if segments:
            non_empty = {k: v for k, v in segments.items() if v and v.strip()}
            if non_empty:
                best, _, _ = self.classifier.score_segments(
                    non_empty,
                    window_tokens=TIER1_WINDOW_TOKENS,
                    overlap_tokens=TIER1_OVERLAP_TOKENS,
                )
                return best, (time.perf_counter() - start) * 1000.0
        score = self.classifier.score_text(
            text,
            window_tokens=TIER1_WINDOW_TOKENS,
            overlap_tokens=TIER1_OVERLAP_TOKENS,
        )
        return score, (time.perf_counter() - start) * 1000.0

    def score_with_details(
        self,
        text: str,
        *,
        segments: Mapping[str, str] | None = None,
    ) -> tuple[float, str | None, dict[str, float], float]:
        """Score segments separately and report the top-scoring source segment."""
        start = time.perf_counter()
        target_segments: dict[str, str] = {}
        if segments:
            target_segments = {k: v for k, v in segments.items() if v and v.strip()}
        if not target_segments and text.strip():
            target_segments = {"text": text}
        if not target_segments:
            return 0.0, None, {}, (time.perf_counter() - start) * 1000.0

        best, top_seg, per_seg = self.classifier.score_segments(
            target_segments,
            window_tokens=TIER1_WINDOW_TOKENS,
            overlap_tokens=TIER1_OVERLAP_TOKENS,
        )
        return best, top_seg, per_seg, (time.perf_counter() - start) * 1000.0
