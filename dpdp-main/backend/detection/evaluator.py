"""Standardized Evaluation Module for PII Detection & Entity Recognition System.

Calculates real Accuracy, Precision, Recall, F1-score, per-entity performance,
and Confusion Matrix against annotated ground-truth datasets.
"""

from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from detection.gliner_engine import GLiNERDetectionEngine
from detection.entity_merger import EntityMerger
from detection.presidio_engine import PresidioDetectionEngine
from schemas.analysis_schema import (
    DetectionEvaluationReport,
    EntityEvaluationMetric,
)
from schemas.detection_schema import DetectedEntity

logger = logging.getLogger("privacy_gateway.detection_evaluator")

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "evaluation_dataset.json"


class DetectionEvaluator:
    """Evaluates the multi-engine PII detection pipeline against ground-truth benchmarks."""

    def __init__(
        self,
        presidio_engine: Optional[PresidioDetectionEngine] = None,
        gliner_engine: Optional[GLiNERDetectionEngine] = None,
        business_recognizer: Optional[Any] = None,
        entity_merger: Optional[EntityMerger] = None,
    ) -> None:
        from documents.business_recognizers import BusinessFieldRecognizer

        self.presidio = presidio_engine or PresidioDetectionEngine()
        self.gliner = gliner_engine or GLiNERDetectionEngine()
        self.business_recognizer = business_recognizer or BusinessFieldRecognizer()
        self.merger = entity_merger or EntityMerger()

    def evaluate(
        self, dataset_path: Optional[str] = None
    ) -> DetectionEvaluationReport:
        """Run evaluation benchmark across annotated ground truth samples."""
        path = Path(dataset_path) if dataset_path else DEFAULT_DATASET_PATH

        if not path.exists():
            return DetectionEvaluationReport(
                available=False,
                message="Evaluation metrics unavailable — annotated ground-truth dataset required.",
            )

        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as exc:
            logger.error("Failed to read evaluation dataset: %s", exc)
            return DetectionEvaluationReport(
                available=False,
                message=f"Evaluation metrics unavailable — failed to parse dataset: {exc}",
            )

        samples = data.get("samples", [])
        if not samples:
            return DetectionEvaluationReport(
                available=False,
                message="Evaluation metrics unavailable — annotated ground-truth dataset required.",
            )

        dataset_name = data.get("dataset_name", "MineArena Ground-Truth Benchmark")

        # Entity tracking statistics
        tp_by_type: Dict[str, int] = {}
        fp_by_type: Dict[str, int] = {}
        fn_by_type: Dict[str, int] = {}
        support_by_type: Dict[str, int] = {}
        confusion_matrix: Dict[str, Dict[str, int]] = {}
        all_entity_types: Set[str] = set()

        total_true_positives = 0
        total_false_positives = 0
        total_false_negatives = 0
        total_true_negatives = 0

        for sample in samples:
            text = sample.get("text", "")
            gt_list = sample.get("entities", [])

            # Run detection pipeline
            presidio_preds = self.presidio.detect(text) if text.strip() else []
            gliner_preds = (
                self.gliner.predict(text)
                if (self.gliner and getattr(self.gliner, "initialized", False) and text.strip())
                else []
            )
            biz_preds = self.business_recognizer.detect(text) if text.strip() else []
            merged_preds = self.merger.merge(text, presidio_preds, gliner_preds + biz_preds)

            matched_gt_indices: Set[int] = set()
            matched_pred_indices: Set[int] = set()

            # Record support
            for gt in gt_list:
                g_type = gt.get("entity_type", "UNKNOWN").upper()
                all_entity_types.add(g_type)
                support_by_type[g_type] = support_by_type.get(g_type, 0) + 1

            # Match predictions against ground truth
            for p_idx, pred in enumerate(merged_preds):
                p_type = pred.entity_type.upper()
                all_entity_types.add(p_type)
                best_match_idx = -1
                best_overlap = 0

                for g_idx, gt in enumerate(gt_list):
                    if g_idx in matched_gt_indices:
                        continue
                    g_type = gt.get("entity_type", "").upper()
                    if g_type != p_type:
                        continue

                    # Calculate character span overlap
                    g_start = gt.get("start", -1)
                    g_end = gt.get("end", -1)
                    overlap = max(0, min(pred.end, g_end) - max(pred.start, g_start))

                    # Substring text match fallback
                    gt_text = gt.get("text", "").strip().lower()
                    pred_text = pred.text.strip().lower()
                    if overlap > 0 or (gt_text and (gt_text in pred_text or pred_text in gt_text)):
                        match_score = overlap if overlap > 0 else 1
                        if match_score > best_overlap:
                            best_overlap = match_score
                            best_match_idx = g_idx

                if best_match_idx >= 0:
                    matched_gt_indices.add(best_match_idx)
                    matched_pred_indices.add(p_idx)
                    tp_by_type[p_type] = tp_by_type.get(p_type, 0) + 1
                    total_true_positives += 1

                    # Record in confusion matrix
                    if p_type not in confusion_matrix:
                        confusion_matrix[p_type] = {}
                    confusion_matrix[p_type][p_type] = confusion_matrix[p_type].get(p_type, 0) + 1
                else:
                    # Unmatched prediction -> False Positive
                    fp_by_type[p_type] = fp_by_type.get(p_type, 0) + 1
                    total_false_positives += 1

                    if "NO_ENTITY" not in confusion_matrix:
                        confusion_matrix["NO_ENTITY"] = {}
                    confusion_matrix["NO_ENTITY"][p_type] = confusion_matrix["NO_ENTITY"].get(p_type, 0) + 1

            # Any ground truth not matched -> False Negative
            for g_idx, gt in enumerate(gt_list):
                if g_idx not in matched_gt_indices:
                    g_type = gt.get("entity_type", "UNKNOWN").upper()
                    fn_by_type[g_type] = fn_by_type.get(g_type, 0) + 1
                    total_false_negatives += 1

                    if g_type not in confusion_matrix:
                        confusion_matrix[g_type] = {}
                    confusion_matrix[g_type]["MISSED"] = confusion_matrix[g_type].get("MISSED", 0) + 1

            # True Negatives (for samples with empty or zero entities)
            if not gt_list and not merged_preds:
                total_true_negatives += 1

        # Calculate per-entity metrics
        entity_metrics: List[EntityEvaluationMetric] = []
        for etype in sorted(all_entity_types):
            tp = tp_by_type.get(etype, 0)
            fp = fp_by_type.get(etype, 0)
            fn = fn_by_type.get(etype, 0)
            sup = support_by_type.get(etype, 0)

            prec = (tp / (tp + fp)) if (tp + fp) > 0 else (1.0 if sup == 0 and fp == 0 else 0.0)
            rec = (tp / (tp + fn)) if (tp + fn) > 0 else (1.0 if sup == 0 else 0.0)
            f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

            entity_metrics.append(
                EntityEvaluationMetric(
                    entity_type=etype,
                    precision=round(prec * 100.0, 2),
                    recall=round(rec * 100.0, 2),
                    f1_score=round(f1 * 100.0, 2),
                    support=sup,
                    true_positives=tp,
                    false_positives=fp,
                    false_negatives=fn,
                )
            )

        # Macro / Overall metrics
        overall_prec = (
            (total_true_positives / (total_true_positives + total_false_positives))
            if (total_true_positives + total_false_positives) > 0
            else 0.0
        )
        overall_rec = (
            (total_true_positives / (total_true_positives + total_false_negatives))
            if (total_true_positives + total_false_negatives) > 0
            else 0.0
        )
        overall_f1 = (
            (2.0 * overall_prec * overall_rec / (overall_prec + overall_rec))
            if (overall_prec + overall_rec) > 0
            else 0.0
        )
        total_eval_points = (
            total_true_positives + total_false_positives + total_false_negatives + total_true_negatives
        )
        overall_acc = (
            ((total_true_positives + total_true_negatives) / total_eval_points)
            if total_eval_points > 0
            else 0.0
        )

        return DetectionEvaluationReport(
            available=True,
            message="Annotated ground-truth evaluation completed successfully.",
            evaluation_date=datetime.now(timezone.utc).isoformat(),
            sample_count=len(samples),
            dataset_name=dataset_name,
            overall_accuracy=round(overall_acc * 100.0, 2),
            overall_precision=round(overall_prec * 100.0, 2),
            overall_recall=round(overall_rec * 100.0, 2),
            overall_f1=round(overall_f1 * 100.0, 2),
            entity_metrics=entity_metrics,
            confusion_matrix=confusion_matrix,
            evaluated_components=[
                "Microsoft Presidio Analyzer (Rule & Context Engines)",
                "GLiNER Zero-Shot Bi-Encoder (Local weights)",
                "Custom Indian PII Recognizers (Aadhaar, PAN, GSTIN, Voter ID, Passport)",
                "Contextual Business Financial Entity Recognizers",
            ],
        )
