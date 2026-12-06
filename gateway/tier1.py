"""Tier 1 semantic prompt-injection classifier with multi-scale windows and length-aware aggregation."""

from __future__ import annotations

import time
from typing import Mapping

from gateway.deberta import DebertaOnnxClassifier
from gateway.detection_config import DetectionSectionConfig
from gateway.windowing import SegmentAggregation

TIER1_WINDOW_TOKENS = 400
TIER1_OVERLAP_TOKENS = 64


class Tier1:
    """Multi-scale, structure-aware DeBERTa-v3 ONNX scorer run per extracted segment."""

    def __init__(
        self,
        classifier: DebertaOnnxClassifier | None = None,
        *,
        cfg: DetectionSectionConfig | None = None,
    ) -> None:
        self.classifier = classifier or DebertaOnnxClassifier()
        self.cfg = cfg or DetectionSectionConfig()
        self.guard_status = self.classifier.status

    def score(
        self,
        text: str,
        *,
        segments: Mapping[str, str] | None = None,
    ) -> tuple[float | None, float]:
        """Score text (or each segment separately) and return (aggregated_score, elapsed_ms)."""
        start = time.perf_counter()
        target: dict[str, str] = {}
        if segments:
            target = {k: v for k, v in segments.items() if v and v.strip()}
        if not target and (text or "").strip():
            target = {"text": text}
        if not target:
            return 0.0, (time.perf_counter() - start) * 1000.0
        best, _, _, _ = self.classifier.score_segments_multiscale(target, cfg=self.cfg)
        return best, (time.perf_counter() - start) * 1000.0

    def score_with_details(
        self,
        text: str,
        *,
        segments: Mapping[str, str] | None = None,
    ) -> tuple[float, str | None, dict[str, float], float]:
        """Score segments separately and report the top-scoring source segment."""
        best, top_seg, per_agg, _, elapsed = self.score_with_agg(text, segments=segments)
        per_seg = {name: agg.aggregated_score for name, agg in per_agg.items()}
        return best, top_seg, per_seg, elapsed

    def score_with_agg(
        self,
        text: str,
        *,
        segments: Mapping[str, str] | None = None,
    ) -> tuple[float, str | None, dict[str, SegmentAggregation], bool, float]:
        """Score segments with multi-scale windows and return full SegmentAggregation details."""
        start = time.perf_counter()
        target_segments: dict[str, str] = {}
        if segments:
            target_segments = {k: v for k, v in segments.items() if v and v.strip()}
        if not target_segments and (text or "").strip():
            target_segments = {"text": text}
        if not target_segments:
            return 0.0, None, {}, False, (time.perf_counter() - start) * 1000.0

        best, top_seg, per_agg, partially_scanned = self.classifier.score_segments_multiscale(
            target_segments,
            cfg=self.cfg,
        )
        return best, top_seg, per_agg, partially_scanned, (time.perf_counter() - start) * 1000.0
