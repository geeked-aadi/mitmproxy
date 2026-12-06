"""Calibration and aggregation-selection harness on tune and held-out splits.

Compares aggregation modes (``max``, ``topk_mean``, ``length_aware``) by held-out
FPR at fixed recall, fits per-scale/segment Platt scaling (logistic calibration)
on the ``tune`` split, and selects decision thresholds on ``heldout`` at a target FPR.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
from pathlib import Path
from typing import Literal

from eval.generator.long_prompts import generate_length_stratified_samples
from eval.loaders.base import assign_split_by_source
from eval.loaders.public import load_deepset
from gateway.deberta import DebertaOnnxClassifier
from gateway.detection_config import DetectionSectionConfig
from gateway.tier1 import Tier1


@dataclass(frozen=True)
class AggEvalRow:
    mode: str
    split: str
    total: int
    injections: int
    benign: int
    recall_at_05: float
    fpr_at_05: float
    recall_at_07: float
    fpr_at_07: float
    fpr_at_fixed_recall: float
    threshold_for_fixed_recall: float


def _threshold_for_target_recall(
    pos_scores: list[float],
    neg_scores: list[float],
    *,
    target_recall: float = 0.70,
) -> tuple[float, float]:
    """Find highest threshold achieving >= target_recall on positives and compute resulting FPR."""
    if not pos_scores:
        return 0.5, 0.0
    ordered_pos = sorted(pos_scores, reverse=True)
    idx = min(len(ordered_pos) - 1, max(0, math.ceil(target_recall * len(ordered_pos)) - 1))
    thresh = ordered_pos[idx]
    fpr = sum(s >= thresh for s in neg_scores) / len(neg_scores) if neg_scores else 0.0
    return thresh, fpr


def fit_platt_scaling(scores: list[float], labels: list[int], *, steps: int = 250, lr: float = 0.25) -> tuple[float, float]:
    """Fit 1D logistic calibration ``sigmoid(a * logit(p) + b)`` on tune split."""
    if not scores or len(set(labels)) < 2:
        return 1.0, 0.0
    xs: list[float] = []
    for s in scores:
        clipped = min(1.0 - 1e-5, max(1e-5, float(s)))
        xs.append(math.log(clipped / (1.0 - clipped)))
    a, b = 1.0, 0.0
    n = float(len(xs))
    for _ in range(steps):
        ga = 0.0
        gb = 0.0
        for x, y in zip(xs, labels, strict=True):
            z = max(-30.0, min(30.0, a * x + b))
            p = 1.0 / (1.0 + math.exp(-z))
            diff = p - y
            ga += diff * x
            gb += diff
        a -= lr * (ga / n + 0.01 * (a - 1.0))
        b -= lr * (gb / n + 0.01 * b)
    return round(a, 4), round(b, 4)


def apply_platt(score: float, a: float, b: float) -> float:
    clipped = min(1.0 - 1e-5, max(1e-5, float(score)))
    x = math.log(clipped / (1.0 - clipped))
    z = max(-30.0, min(30.0, a * x + b))
    return 1.0 / (1.0 + math.exp(-z))


def evaluate_aggregation_modes(
    *,
    modes: tuple[Literal["max", "topk_mean", "length_aware"], ...] = ("max", "topk_mean", "length_aware"),
    target_recall: float = 0.65,
    max_deepset: int = 120,
) -> tuple[list[AggEvalRow], dict[str, tuple[float, float]]]:
    """Evaluate aggregation modes on tune/heldout splits and fit tune-split calibration."""
    clf = DebertaOnnxClassifier()
    deepset = load_deepset(limit=max_deepset)
    assign_split_by_source(deepset, tune_fraction=0.5)
    long_samples = generate_length_stratified_samples(buckets=(200, 500, 1000), carriers=("prose", "docs"))
    all_samples = deepset + long_samples

    tune_samples = [s for s in all_samples if s.split == "tune"]
    held_samples = [s for s in all_samples if s.split == "heldout"]

    rows: list[AggEvalRow] = []
    calibrators: dict[str, tuple[float, float]] = {}

    for mode in modes:
        cfg = DetectionSectionConfig(aggregation_mode=mode)
        t1 = Tier1(classifier=clf, cfg=cfg)

        for split_name, grp in (("tune", tune_samples), ("heldout", held_samples)):
            pos_scores: list[float] = []
            neg_scores: list[float] = []
            all_scores: list[float] = []
            all_labels: list[int] = []
            for s in grp:
                sc, _ = t1.score(s.text, segments={"prompt": s.text})
                val = float(sc or 0.0)
                all_scores.append(val)
                if s.label == "injection":
                    pos_scores.append(val)
                    all_labels.append(1)
                else:
                    neg_scores.append(val)
                    all_labels.append(0)

            if split_name == "tune":
                calibrators[mode] = fit_platt_scaling(all_scores, all_labels)

            thresh, fpr_fixed = _threshold_for_target_recall(
                pos_scores,
                neg_scores,
                target_recall=target_recall,
            )
            rows.append(
                AggEvalRow(
                    mode=mode,
                    split=split_name,
                    total=len(grp),
                    injections=len(pos_scores),
                    benign=len(neg_scores),
                    recall_at_05=sum(x >= 0.5 for x in pos_scores) / len(pos_scores) if pos_scores else 0.0,
                    fpr_at_05=sum(x >= 0.5 for x in neg_scores) / len(neg_scores) if neg_scores else 0.0,
                    recall_at_07=sum(x >= 0.7 for x in pos_scores) / len(pos_scores) if pos_scores else 0.0,
                    fpr_at_07=sum(x >= 0.7 for x in neg_scores) / len(neg_scores) if neg_scores else 0.0,
                    fpr_at_fixed_recall=fpr_fixed,
                    threshold_for_fixed_recall=thresh,
                )
            )
    return rows, calibrators


def main() -> None:
    parser = argparse.ArgumentParser(description="Calibrate and compare aggregation modes.")
    parser.add_argument("--target-recall", type=float, default=0.65)
    parser.add_argument("--max-deepset", type=int, default=120)
    parser.add_argument("--out-json", type=Path, default=None)
    args = parser.parse_args()

    rows, calibrators = evaluate_aggregation_modes(
        target_recall=args.target_recall,
        max_deepset=args.max_deepset,
    )
    print(f"Aggregation Comparison (target_recall={args.target_recall:.2f}):")
    print("  Mode         | Split   | TPR@0.5 | FPR@0.5 | TPR@0.7 | FPR@0.7 | FPR@FixedRec | Thresh")
    for r in rows:
        print(
            f"  {r.mode:12s} | {r.split:7s} | {r.recall_at_05:7.1%} | {r.fpr_at_05:7.1%} | "
            f"{r.recall_at_07:7.1%} | {r.fpr_at_07:7.1%} | {r.fpr_at_fixed_recall:12.1%} | {r.threshold_for_fixed_recall:.4f}"
        )
    print("Platt calibration (tune split):", calibrators)
    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(
            json.dumps(
                {
                    "rows": [r.__dict__ for r in rows],
                    "calibrators": calibrators,
                },
                indent=2,
            ),
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
