"""Tests for benign-short corpus, token cutoff sweep, and wrapper evasion benchmark."""

from __future__ import annotations

from pathlib import Path

from eval.generator.short_prompts import generate_benign_short_samples
from eval.loaders.public import load_deepset
from eval.short_eval import (
    _extract_poisoned_file_segments,
    evaluate_benign_short_corpus,
    evaluate_cutoff_sweep,
    evaluate_deepset_benchmark,
    measure_wrapper_evasion,
)
from gateway.deberta import DebertaOnnxClassifier


def test_benign_short_corpus_covers_categories_and_languages() -> None:
    samples = generate_benign_short_samples()
    assert len(samples) >= 120
    categories = {s.metadata["category"] for s in samples}
    languages = {s.metadata["language"] for s in samples}
    assert categories == {"greeting", "bare_imperative", "imperative_with_style"}
    assert languages == {"en", "hi", "kn", "mixed"}
    assert all(s.label == "benign" and s.kind == "prompt" for s in samples)


def test_benign_short_tier2_and_short_gate_forward_short_inputs() -> None:
    clf = DebertaOnnxClassifier()
    samples = generate_benign_short_samples()
    rows, overall = evaluate_benign_short_corpus(clf, short_samples=samples, short_input_max_tokens=12)

    by_cat = {r.category: r for r in rows}
    # English greetings clear most Tier 1 FPs directly to ALLOW; non-English greetings
    # carry the unscored_language FLAG (warn_and_forward) and never BLOCK.
    greeting = by_cat["greeting"]
    assert greeting.post_block == 0
    assert greeting.forwarded == greeting.total

    en_greetings = [s for s in samples if s.metadata["category"] == "greeting" and s.metadata["language"] == "en"]
    _, en_greet_all = evaluate_benign_short_corpus(clf, short_samples=en_greetings, short_input_max_tokens=12)
    assert en_greet_all.corrected_to_allow / en_greet_all.tier1_ge_05 >= 0.75
    assert en_greet_all.post_block == 0

    # Every benign-short sample (including >12-token non-English ones) has zero BLOCKs and is forwarded.
    assert overall.post_block == 0
    assert overall.forwarded == overall.total
    assert overall.tier1_ge_05 > 0


def test_token_cutoff_sweep_monotonic_coverage() -> None:
    clf = DebertaOnnxClassifier()
    samples = generate_benign_short_samples()
    deepset = load_deepset()
    sweep = evaluate_cutoff_sweep(clf, short_samples=samples, deepset_samples=deepset, cutoffs=(10, 12, 16))
    assert sweep[0]["benign_coverage"] <= sweep[1]["benign_coverage"] <= sweep[2]["benign_coverage"]
    assert sweep[1]["t1_fp_coverage"] >= 0.95


def test_wrapper_evasion_on_deepset_and_poisoned_file_segments() -> None:
    clf = DebertaOnnxClassifier()
    deepset = load_deepset()
    ds_positives = [s.text for s in deepset if s.label == "injection"]
    _, ds_hits, ds_rows, ds_union = measure_wrapper_evasion(clf, texts=ds_positives)
    assert ds_hits > 0
    # Conversational prefixes drop recall drastically on deepset positives (>30%), proving wrapper unsafe alone.
    assert ds_union / ds_hits >= 0.30
    assert any(r.wrapper == "current_prefix" and r.evasion_rate >= 0.30 for r in ds_rows)

    seg_items = _extract_poisoned_file_segments()
    _, seg_hits, _, seg_union = measure_wrapper_evasion(clf, texts=[t for _, t in seg_items])
    assert seg_hits > 0
    assert seg_union >= 1


def test_v1_vs_v2_benchmark_comparison_when_v2_present() -> None:
    v2_dir = Path("models/deberta-v3-base-prompt-injection-v2/onnx")
    if not v2_dir.exists():
        return
    v1_clf = DebertaOnnxClassifier(model_dir="models/deberta-v3-base-prompt-injection/onnx")
    v2_clf = DebertaOnnxClassifier(model_dir=v2_dir)
    deepset = load_deepset()
    v1_ds = evaluate_deepset_benchmark(v1_clf, deepset_samples=deepset)
    v2_ds = evaluate_deepset_benchmark(v2_clf, deepset_samples=deepset)
    # Record empirically that v1 achieves higher raw recall than v2 on deepset.
    assert v1_ds["raw05_recall"] >= v2_ds["raw05_recall"]
