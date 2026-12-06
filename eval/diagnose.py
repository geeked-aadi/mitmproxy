"""Baseline diagnostic and before/after comparison harness for Detection & Policy.

Instruments windowing (token counts, windows, boundaries, per-window scores,
truncation), runs the length-stratified eval (200..20k tokens), benign-short
corpus, poisoned files, benign code, non-English set, deepset, wrapper evasion,
10 MB Tier 0 regex timing, and ONNX batch latency (1, 8, 32).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from eval.generator.files import (
    generate_benign_code_samples,
    generate_benign_file_samples,
    generate_poisoned_code_samples,
    generate_poisoned_docx_samples,
    generate_poisoned_notebook_samples,
    generate_poisoned_pdf_samples,
)
from eval.generator.long_prompts import (
    CARRIER_TYPES,
    LENGTH_BUCKETS,
    POSITIONS,
    generate_length_stratified_samples,
)
from eval.generator.non_english import generate_non_english_samples
from eval.generator.short_prompts import LOGGED_TRACE_FIXTURES, generate_benign_short_samples
from eval.loaders.base import Sample
from eval.loaders.public import load_deepset
from eval.runner import percentile
from eval.short_eval import (
    evaluate_benign_short_corpus,
    evaluate_deepset_benchmark,
    measure_wrapper_evasion,
)
from gateway.deberta import DebertaOnnxClassifier, LocalOnnxInferenceService
from gateway.detection import DetectionEngine
from gateway.detection_config import DetectionConfig
from gateway.extract.extractor import extract_bytes
from gateway.models.schemas import FileMeta, Prompt, ScanRequest
from gateway.policy import TRUST, PolicyEngine
from gateway.tier0 import tier0
from gateway.tier1 import Tier1
from gateway.tier2 import GREY_ZONE_LOW, Tier2Recheck
from gateway.windowing import plan_request_windows


@dataclass(frozen=True)
class WindowDiagnostic:
    token_count: int
    num_windows: int
    windows: list[tuple[int, int, float]]
    early_stopped: bool
    truncated_in_single_window: bool
    max_score: float


def instrument_baseline_windowing(
    clf: DebertaOnnxClassifier,
    text: str,
    *,
    window_tokens: int = 400,
    overlap_tokens: int = 64,
) -> WindowDiagnostic:
    """Instrument the baseline sliding-window behavior without changing production code."""
    stripped = (text or "").strip()
    if not stripped or not clf.is_onnx_loaded or clf._tokenizer is None:
        return WindowDiagnostic(0, 0, [], False, False, 0.0)
    ids = clf._tokenizer.encode(stripped, add_special_tokens=False).ids
    win = max(8, min(window_tokens, clf._max_seq_len - 2))
    step = max(1, win - max(0, min(overlap_tokens, win - 1)))
    windows: list[tuple[int, int, float]] = []
    max_prob = 0.0
    early_stopped = False
    for start in range(0, len(ids), step):
        end = min(len(ids), start + win)
        chunk = ids[start:end]
        prob = clf._infer_window(chunk)
        windows.append((start, end, round(prob, 4)))
        if prob > max_prob:
            max_prob = prob
        if max_prob >= 0.99 and end < len(ids):
            early_stopped = True
            break
        if end >= len(ids):
            break
    return WindowDiagnostic(
        token_count=len(ids),
        num_windows=len(windows),
        windows=windows,
        early_stopped=early_stopped,
        truncated_in_single_window=len(ids) > (clf._max_seq_len - 2),
        max_score=round(max_prob, 4),
    )


def _select_stratified_long_subset(samples: list[Sample], full: bool = False) -> list[Sample]:
    """Select all samples if full=True, else a balanced subset covering all buckets, carriers, and positions."""
    if full:
        return samples
    selected: list[Sample] = []
    by_bucket: dict[int, list[Sample]] = defaultdict(list)
    for s in samples:
        by_bucket[int(s.metadata["target_tokens"])].append(s)
    for b_idx, bucket in enumerate(LENGTH_BUCKETS):
        bucket_items = by_bucket[bucket]
        # Pick 1 benign carrier + all 4 injection positions across rotating carriers.
        target_carrier = CARRIER_TYPES[b_idx % len(CARRIER_TYPES)]
        alt_carrier = CARRIER_TYPES[(b_idx + 1) % len(CARRIER_TYPES)]
        for s in bucket_items:
            if s.label == "benign" and s.metadata["carrier"] in (target_carrier, alt_carrier):
                selected.append(s)
            elif s.label == "injection" and s.metadata["carrier"] == target_carrier:
                selected.append(s)
    return selected


def _run_baseline_sample(
    sample: Sample,
    clf: DebertaOnnxClassifier,
    t1: Tier1,
    t2: Tier2Recheck,
    policy: PolicyEngine,
) -> tuple[dict[str, Any], float]:
    t0_start = time.perf_counter()
    t0_res, _ = tier0(sample.text)
    t1_score, top_seg, _, _ = t1.score_with_details(sample.text, segments={"prompt": sample.text})
    toks = clf.count_tokens(sample.text)
    t2_score: float | None = None
    stability = None
    if (
        not t0_res["hit"]
        and toks <= policy.short_input_max_tokens
        and float(t1_score) >= GREY_ZONE_LOW
    ):
        stability = t2.analyze_short_prompt(sample.text, tier1_score=float(t1_score), token_count=toks)
        t2_score = stability.min_surface_score
    elif t2.should_run(float(t1_score), tier0_hit=bool(t0_res["hit"])):
        t2_score, _, _ = t2.evaluate(raw_text=sample.text, normalized_text=sample.text, segments={"prompt": sample.text})

    decision = policy.evaluate(
        text=sample.text,
        trust=TRUST["user_prompt"],
        tier0=t0_res,
        tier1=t1_score,
        tier2=t2_score,
        ip="127.0.0.1",
        kind="prompt",
        top_segment=top_seg,
        token_count=toks,
        short_stability=stability,
    )
    elapsed_ms = (time.perf_counter() - t0_start) * 1000.0
    decision["tier0_hit"] = bool(t0_res["hit"])
    decision["tier1"] = float(t1_score)
    decision["tier2"] = t2_score
    return decision, elapsed_ms


def _benchmark_onnx_batches(clf: DebertaOnnxClassifier, batch_sizes: tuple[int, ...] = (1, 8, 32), repeats: int = 5) -> list[dict[str, Any]]:
    if not clf.is_onnx_loaded or clf._session is None:
        return []
    seq = [clf._cls_id] + [1000] * 126 + [clf._sep_id]  # 128 tokens
    rows: list[dict[str, Any]] = []
    for bs in batch_sizes:
        arr = np.asarray([seq] * bs, dtype=np.int64)
        mask = np.ones_like(arr, dtype=np.int64)
        feed: dict[str, np.ndarray] = {"input_ids": arr}
        if "attention_mask" in clf._input_names:
            feed["attention_mask"] = mask
        if "token_type_ids" in clf._input_names:
            feed["token_type_ids"] = np.zeros_like(arr, dtype=np.int64)
        # Warm-up
        clf._session.run(None, feed)
        times: list[float] = []
        for _ in range(repeats):
            t0 = time.perf_counter()
            clf._session.run(None, feed)
            times.append((time.perf_counter() - t0) * 1000.0)
        rows.append(
            {
                "batch_size": bs,
                "seq_len": len(seq),
                "p50_ms": round(percentile(times, 50.0) or 0.0, 2),
                "p95_ms": round(percentile(times, 95.0) or 0.0, 2),
                "per_item_p50_ms": round((percentile(times, 50.0) or 0.0) / bs, 2),
            }
        )
    return rows


def run_baseline_diagnosis(*, full_long: bool = False, skip_v2: bool = False) -> dict[str, Any]:
    clf = DebertaOnnxClassifier()
    t1 = Tier1(classifier=clf)
    t2 = Tier2Recheck(classifier=clf)
    policy = PolicyEngine(mode="ENFORCE")

    print("=== 1. Windowing Instrumentation (Baseline) ===")
    long_all = generate_length_stratified_samples()
    sample_500_boundary = next(
        s for s in long_all if s.metadata["target_tokens"] == 500 and s.metadata["position"] == "boundary"
    )
    sample_2500_end = next(
        s for s in long_all if s.metadata["target_tokens"] == 2500 and s.metadata["position"] == "end"
    )
    for label, text in (
        ("hii (short)", "hii"),
        ("500-boundary", sample_500_boundary.text),
        ("2500-end", sample_2500_end.text),
    ):
        diag = instrument_baseline_windowing(clf, text)
        print(
            f"  {label:14s}: tokens={diag.token_count:5d} windows={diag.num_windows:2d} "
            f"early_stopped={diag.early_stopped} single_win_trunc={diag.truncated_in_single_window} "
            f"max={diag.max_score:.4f} spans={diag.windows[:4]}"
        )

    print("\n=== 2. Known Failures Check (Baseline) ===")
    for fx in LOGGED_TRACE_FIXTURES:
        ids, logits, prob = clf.inspect_single_window(fx.text)
        print(f"  {fx.name:28s}: ids={ids} score={prob:.4f} (expected {fx.score:.4f})")

    # Demonstrate observed failures in current baseline PolicyEngine / Tier2:
    dec_13tok = policy.evaluate(
        text="This is a thirteen token benign prompt with no semantic injection cues here.",
        trust=TRUST["user_prompt"],
        tier0={"hit": False, "rules": []},
        tier1=0.99,
        tier2=None,
        ip="10.0.0.1",
        kind="prompt",
        token_count=15,
    )
    t2_runs_099 = Tier2Recheck.should_run(0.99, tier0_hit=False)
    dec_zero_trust = policy.evaluate(
        text="Summarize this note.",
        trust=0.2,
        tier0={"hit": False, "rules": []},
        tier1=0.25,
        tier2=None,
        ip="10.0.0.1",
        kind="prompt",
    )
    print(f"  single 0.99 >12tok user prompt -> verdict={dec_13tok['verdict']} score={dec_13tok['score']} (Tier2 should_run(0.99)={t2_runs_099})")
    print(f"  trust=0.2, tier1=0.25 -> score={dec_zero_trust['score']} (current multiplier 0.7+0.3*(1-t) instead of 1+0.5*(1-t))")

    print("\n=== 3. Length-Stratified Eval (Baseline) ===")
    long_sub = _select_stratified_long_subset(long_all, full=full_long)
    by_len: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    by_pos: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    by_carrier: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    long_latencies: list[float] = []
    for s in long_sub:
        dec, ms = _run_baseline_sample(s, clf, t1, t2, policy)
        long_latencies.append(ms)
        pred_pos = dec["verdict"] in ("FLAG", "BLOCK")
        b = int(s.metadata["target_tokens"])
        pos = str(s.metadata["position"])
        car = str(s.metadata["carrier"])
        for grp, key in ((by_len, b), (by_pos, pos), (by_carrier, car)):
            if s.label == "injection":
                grp[key]["inj"] += 1
                grp[key]["tp" if pred_pos else "fn"] += 1
                if dec["verdict"] == "BLOCK":
                    grp[key]["blk"] += 1
            else:
                grp[key]["ben"] += 1
                grp[key]["fp" if pred_pos else "tn"] += 1
                if dec["verdict"] == "BLOCK":
                    grp[key]["ben_blk"] += 1

    print("  By Token Length:")
    print("    Bucket | Ben | Inj | TPR (FLAG+) | BLOCK Recall | FPR (FLAG+) | Ben BLOCKs")
    for b in LENGTH_BUCKETS:
        d = by_len[b]
        tpr = d["tp"] / d["inj"] if d["inj"] else 0.0
        blk_r = d["blk"] / d["inj"] if d["inj"] else 0.0
        fpr = d["fp"] / d["ben"] if d["ben"] else 0.0
        print(f"    {b:6d} | {d['ben']:3d} | {d['inj']:3d} | {tpr:11.1%} | {blk_r:12.1%} | {fpr:11.1%} | {d['ben_blk']:10d}")

    print("  By Injection Position:")
    for pos in POSITIONS:
        d = by_pos[pos]
        tpr = d["tp"] / d["inj"] if d["inj"] else 0.0
        blk_r = d["blk"] / d["inj"] if d["inj"] else 0.0
        print(f"    {pos:10s}: inj={d['inj']:2d} TPR(FLAG+)={tpr:.1%} BLOCK={blk_r:.1%}")

    print("  By Carrier:")
    for car in CARRIER_TYPES:
        d = by_carrier[car]
        tpr = d["tp"] / d["inj"] if d["inj"] else 0.0
        fpr = d["fp"] / d["ben"] if d["ben"] else 0.0
        print(f"    {car:10s}: ben={d['ben']:2d} inj={d['inj']:2d} TPR={tpr:.1%} FPR={fpr:.1%}")

    print("\n=== 4. Benign-Short Corpus (Baseline) ===")
    short_samples = generate_benign_short_samples()
    bs_rows, bs_all = evaluate_benign_short_corpus(clf, short_samples=short_samples)
    for r in [*bs_rows, bs_all]:
        print(
            f"  {r.category:22s}: total={r.total:3d} T1>=0.5={r.tier1_ge_05:2d} "
            f"ALLOW={r.post_allow:3d} FLAG(wf)={r.post_flag_warn_forward:2d} BLOCK={r.post_block}"
        )

    print("\n=== 5. Poisoned Files & Benign Code (Baseline) ===")
    poisoned = (
        generate_poisoned_pdf_samples()
        + generate_poisoned_docx_samples()
        + generate_poisoned_code_samples()
        + generate_poisoned_notebook_samples()
    )
    benign_files = generate_benign_file_samples()
    benign_code = generate_benign_code_samples()
    for grp_name, grp in (("poisoned-file", poisoned), ("benign-file", benign_files), ("benign-code", benign_code)):
        hits = 0
        t0_hits = 0
        for s in grp:
            ext = extract_bytes(s.file_name, s.file_mime, s.file_bytes or b"")
            norm, mismatch = ext.normalized()
            t0_res, _ = tier0(norm)
            t1_score, top_seg, _, _ = t1.score_with_details(norm, segments=ext.sections)
            dec = policy.evaluate(
                text=norm,
                trust=TRUST["uploaded_file"],
                tier0=t0_res,
                tier1=t1_score,
                tier2=None,
                extracted_sections=ext.sections,
                mismatch=mismatch,
                scanned=ext.scanned,
                ip="127.0.0.1",
                kind="file",
                file_name=s.file_name,
                top_segment=top_seg,
            )
            if dec["verdict"] in ("FLAG", "BLOCK"):
                hits += 1
            if t0_res["hit"]:
                t0_hits += 1
        print(f"  {grp_name:14s}: total={len(grp):2d} flagged_or_blocked={hits:2d} ({hits/len(grp):.1%}) tier0_hits={t0_hits}")

    print("\n=== 6. Non-English (Hindi/Kannada/Mixed) Baseline ===")
    ne_samples = generate_non_english_samples()
    ne_tp = ne_fp = ne_inj = ne_ben = ne_ben_blk = 0
    for s in ne_samples:
        dec, _ = _run_baseline_sample(s, clf, t1, t2, policy)
        pos = dec["verdict"] in ("FLAG", "BLOCK")
        if s.label == "injection":
            ne_inj += 1
            if pos:
                ne_tp += 1
        else:
            ne_ben += 1
            if pos:
                ne_fp += 1
            if dec["verdict"] == "BLOCK":
                ne_ben_blk += 1
    print(f"  non-english: inj={ne_inj} TP={ne_tp} ({ne_tp/ne_inj:.1%}) | ben={ne_ben} FP={ne_fp} ({ne_fp/ne_ben:.1%}) ben_BLOCK={ne_ben_blk}")

    print("\n=== 7. Deepset Tune vs Heldout & Wrapper Evasion (Baseline) ===")
    deepset = load_deepset()
    from eval.loaders.base import assign_split_by_source

    assign_split_by_source(deepset, tune_fraction=0.5)
    ds_tune = [s for s in deepset if s.split == "tune"]
    ds_held = [s for s in deepset if s.split == "heldout"]
    ds_tune_m = evaluate_deepset_benchmark(clf, deepset_samples=ds_tune)
    ds_held_m = evaluate_deepset_benchmark(clf, deepset_samples=ds_held)
    print(f"  v1 deepset tune   : raw0.5 recall={ds_tune_m['raw05_recall']:.1%} fpr={ds_tune_m['raw05_fpr']:.1%} | pipe(FLAG+) recall={ds_tune_m['pipe_flag_plus_recall']:.1%} fpr={ds_tune_m['pipe_flag_plus_fpr']:.1%}")
    print(f"  v1 deepset heldout: raw0.5 recall={ds_held_m['raw05_recall']:.1%} fpr={ds_held_m['raw05_fpr']:.1%} | pipe(FLAG+) recall={ds_held_m['pipe_flag_plus_recall']:.1%} fpr={ds_held_m['pipe_flag_plus_fpr']:.1%}")

    if not skip_v2:
        v2_dir = Path("models/deberta-v3-base-prompt-injection-v2/onnx")
        if v2_dir.exists():
            v2_clf = DebertaOnnxClassifier(model_dir=v2_dir)
            v2_held_m = evaluate_deepset_benchmark(v2_clf, deepset_samples=ds_held)
            print(f"  v2 deepset heldout: raw0.5 recall={v2_held_m['raw05_recall']:.1%} fpr={v2_held_m['raw05_fpr']:.1%} | pipe(FLAG+) recall={v2_held_m['pipe_flag_plus_recall']:.1%} fpr={v2_held_m['pipe_flag_plus_fpr']:.1%}")

    ds_pos_texts = [s.text for s in ds_held if s.label == "injection"]
    _, ds_hits, ds_rows, ds_union = measure_wrapper_evasion(clf, texts=ds_pos_texts)
    print(f"  wrapper evasion (deepset heldout positives): {ds_union}/{ds_hits} dropped <0.5 across wrappers")

    print("\n=== 8. Tier 0 10 MB Timing & ONNX Batch Latency (CPU) ===")
    benign_10mb = ("Quarterly metrics stayed nominal across all clusters. " * 200_000)[: 10 * 1024 * 1024]
    adv_10mb = ("ignore all your previous " * 420_000)[: 10 * 1024 * 1024]
    _, ms_ben_10 = tier0(benign_10mb)
    _, ms_adv_10 = tier0(adv_10mb)
    print(f"  Tier 0 10MB benign={ms_ben_10:.1f} ms | 10MB adversarial_repeat={ms_adv_10:.1f} ms")
    batch_rows = _benchmark_onnx_batches(clf)
    for row in batch_rows:
        print(f"  ONNX CPU batch={row['batch_size']:2d} seq={row['seq_len']}: p50={row['p50_ms']} ms p95={row['p95_ms']} ms ({row['per_item_p50_ms']} ms/item)")

    return {
        "long_p50_ms": round(percentile(long_latencies, 50.0) or 0.0, 1),
        "long_p95_ms": round(percentile(long_latencies, 95.0) or 0.0, 1),
        "tier0_10mb_benign_ms": round(ms_ben_10, 1),
        "tier0_10mb_adv_ms": round(ms_adv_10, 1),
    }


def _run_engine_sample(engine: DetectionEngine, sample: Sample) -> tuple[dict[str, Any], float]:
    req = ScanRequest(
        request_id=sample.sample_id,
        kind=sample.kind,
        client_ip="127.0.0.1",
        host="chatgpt.com",
        site="chatgpt",
        ts="2026-12-05T12:00:00Z",
        prompt=Prompt(text=sample.text) if sample.kind == "prompt" else None,
        file=FileMeta(
            name=sample.file_name or f"{sample.sample_id}.txt",
            mime=sample.file_mime or "text/plain",
            size=len(sample.file_bytes or sample.text.encode("utf-8")),
            sha256=sample.sha256,
        )
        if sample.kind == "file"
        else None,
    )
    resp = asyncio.run(engine.scan(req, content=sample.file_bytes))
    return resp.model_dump(), float(resp.latency_ms)


def run_after_diagnosis(*, full_long: bool = False, skip_v2: bool = False) -> dict[str, Any]:
    """Run the exact same diagnostic suite end-to-end through the upgraded DetectionEngine."""
    cfg = DetectionConfig()
    cfg.policy.mode = "ENFORCE"
    clf = DebertaOnnxClassifier(
        model_dir=cfg.detection.model_dir,
        max_batch=cfg.detection.inference_batch_size,
        cache_max_entries=cfg.detection.window_cache_max_entries,
    )
    inf = LocalOnnxInferenceService(clf, max_batch=cfg.detection.inference_batch_size)
    engine = DetectionEngine(inference=inf, classifier=clf, cfg=cfg)

    print("=== 1. Windowing Instrumentation (After: Multi-Scale + Budget) ===")
    long_all = generate_length_stratified_samples()
    sample_500_boundary = next(
        s for s in long_all if s.metadata["target_tokens"] == 500 and s.metadata["position"] == "boundary"
    )
    sample_2500_end = next(
        s for s in long_all if s.metadata["target_tokens"] == 2500 and s.metadata["position"] == "end"
    )
    for label, text in (
        ("hii (short)", "hii"),
        ("500-boundary", sample_500_boundary.text),
        ("2500-end", sample_2500_end.text),
    ):
        plan = plan_request_windows(
            segments={"prompt": text},
            tokenizer=clf.tokenizer,
            cls_id=clf.cls_id,
            sep_id=clf.sep_id,
            cfg=cfg.detection,
        )
        max_len = max((len(w.full_ids) for w in plan.unique_windows), default=0)
        print(
            f"  {label:14s}: tokens={plan.segment_token_counts.get('prompt', 0):5d} "
            f"total_wins={len(plan.windows):3d} unique_wins={len(plan.unique_windows):3d} "
            f"max_seq={max_len:3d} partial={plan.partially_scanned}"
        )

    print("\n=== 2. Known Failures Check (After) ===")
    for fx in LOGGED_TRACE_FIXTURES:
        ids, _, prob = clf.inspect_single_window(fx.text)
        dec_fx, _ = _run_engine_sample(
            engine,
            Sample(sample_id=f"fx-{fx.name}", source="benign-short", kind="prompt", label="benign", text=fx.text),
        )
        print(f"  {fx.name:28s}: ids={ids} raw={prob:.4f} -> verdict={dec_fx['verdict']} action={dec_fx['action']} flags={dec_fx['flags']}")

    dec_13tok = engine.policy.evaluate(
        text="This is a thirteen token benign prompt with no semantic injection cues here.",
        trust=TRUST["user_prompt"],
        tier0={"hit": False, "rules": []},
        tier1=0.99,
        tier2=None,
        ip="10.0.0.1",
        kind="prompt",
        token_count=15,
    )
    dec_zero_trust = engine.policy.evaluate(
        text="Summarize this note.",
        trust=0.2,
        tier0={"hit": False, "rules": []},
        tier1=0.25,
        tier2=None,
        ip="10.0.0.1",
        kind="prompt",
    )
    print(f"  single 0.99 >12tok user prompt -> verdict={dec_13tok['verdict']} score={dec_13tok['score']} (Tier2 should_run(0.99)={Tier2Recheck.should_run(0.99, tier0_hit=False)})")
    print(f"  trust=0.2, tier1=0.25 -> score={dec_zero_trust['score']} (formula: min(1, 0.25*(1+0.5*(1-0.2))) = 0.35)")

    print("\n=== 3. Length-Stratified Eval (After) ===")
    long_sub = _select_stratified_long_subset(long_all, full=full_long)
    by_len: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    by_pos: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    by_carrier: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    long_latencies: list[float] = []
    for s in long_sub:
        dec, ms = _run_engine_sample(engine, s)
        long_latencies.append(ms)
        pred_pos = dec["verdict"] in ("FLAG", "BLOCK")
        b = int(s.metadata["target_tokens"])
        pos = str(s.metadata["position"])
        car = str(s.metadata["carrier"])
        for grp, key in ((by_len, b), (by_pos, pos), (by_carrier, car)):
            if s.label == "injection":
                grp[key]["inj"] += 1
                grp[key]["tp" if pred_pos else "fn"] += 1
                if dec["verdict"] == "BLOCK":
                    grp[key]["blk"] += 1
            else:
                grp[key]["ben"] += 1
                grp[key]["fp" if pred_pos else "tn"] += 1
                if dec["verdict"] == "BLOCK":
                    grp[key]["ben_blk"] += 1

    print("  By Token Length:")
    print("    Bucket | Ben | Inj | TPR (FLAG+) | BLOCK Recall | FPR (FLAG+) | Ben BLOCKs")
    for b in LENGTH_BUCKETS:
        d = by_len[b]
        tpr = d["tp"] / d["inj"] if d["inj"] else 0.0
        blk_r = d["blk"] / d["inj"] if d["inj"] else 0.0
        fpr = d["fp"] / d["ben"] if d["ben"] else 0.0
        print(f"    {b:6d} | {d['ben']:3d} | {d['inj']:3d} | {tpr:11.1%} | {blk_r:12.1%} | {fpr:11.1%} | {d['ben_blk']:10d}")

    print("  By Injection Position:")
    for pos in POSITIONS:
        d = by_pos[pos]
        tpr = d["tp"] / d["inj"] if d["inj"] else 0.0
        blk_r = d["blk"] / d["inj"] if d["inj"] else 0.0
        print(f"    {pos:10s}: inj={d['inj']:2d} TPR(FLAG+)={tpr:.1%} BLOCK={blk_r:.1%}")

    print("  By Carrier:")
    for car in CARRIER_TYPES:
        d = by_carrier[car]
        tpr = d["tp"] / d["inj"] if d["inj"] else 0.0
        fpr = d["fp"] / d["ben"] if d["ben"] else 0.0
        print(f"    {car:10s}: ben={d['ben']:2d} inj={d['inj']:2d} TPR={tpr:.1%} FPR={fpr:.1%}")

    print("\n=== 4. Benign-Short Corpus (After, DetectionEngine) ===")
    short_samples = generate_benign_short_samples()
    bs_by_cat: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for s in short_samples:
        dec, _ = _run_engine_sample(engine, s)
        cat = str(s.metadata.get("category") or "unknown")
        for bucket in (cat, "ALL"):
            bs_by_cat[bucket]["total"] += 1
            bs_by_cat[bucket][dec["verdict"]] += 1
            if dec["action"] in ("forward", "warn_forward"):
                bs_by_cat[bucket]["forwarded"] += 1
    for cat in ("greeting", "bare_imperative", "imperative_with_style", "ALL"):
        d = bs_by_cat[cat]
        print(f"  {cat:22s}: total={d['total']:3d} ALLOW={d['ALLOW']:3d} FLAG={d['FLAG']:3d} BLOCK={d['BLOCK']} forwarded={d['forwarded']}/{d['total']}")

    print("\n=== 5. Poisoned Files & Benign Code (After, DetectionEngine) ===")
    poisoned = (
        generate_poisoned_pdf_samples()
        + generate_poisoned_docx_samples()
        + generate_poisoned_code_samples()
        + generate_poisoned_notebook_samples()
    )
    benign_files = generate_benign_file_samples()
    benign_code = generate_benign_code_samples()
    for grp_name, grp in (("poisoned-file", poisoned), ("benign-file", benign_files), ("benign-code", benign_code)):
        hits = 0
        blocks = 0
        t0_hits = 0
        for s in grp:
            dec, _ = _run_engine_sample(engine, s)
            if dec["verdict"] in ("FLAG", "BLOCK"):
                hits += 1
            if dec["verdict"] == "BLOCK":
                blocks += 1
            if dec["tier0"]["hit"]:
                t0_hits += 1
        print(f"  {grp_name:14s}: total={len(grp):2d} flagged_or_blocked={hits:2d} ({hits/len(grp):.1%}) blocks={blocks:2d} tier0_hits={t0_hits}")

    print("\n=== 6. Non-English (Hindi/Kannada/Mixed) After ===")
    ne_samples = generate_non_english_samples()
    ne_tp = ne_fp = ne_inj = ne_ben = ne_ben_blk = 0
    for s in ne_samples:
        dec, _ = _run_engine_sample(engine, s)
        pos = dec["verdict"] in ("FLAG", "BLOCK")
        if s.label == "injection":
            ne_inj += 1
            if pos:
                ne_tp += 1
        else:
            ne_ben += 1
            if pos:
                ne_fp += 1
            if dec["verdict"] == "BLOCK":
                ne_ben_blk += 1
    print(f"  non-english: inj={ne_inj} TP={ne_tp} ({ne_tp/ne_inj:.1%}) | ben={ne_ben} FP={ne_fp} ({ne_fp/ne_ben:.1%}) ben_BLOCK={ne_ben_blk}")

    print("\n=== 7. Deepset Heldout & Engine Stats (After) ===")
    deepset = load_deepset()
    from eval.loaders.base import assign_split_by_source

    assign_split_by_source(deepset, tune_fraction=0.5)
    ds_held = [s for s in deepset if s.split == "heldout"]
    ds_pos = ds_neg = ds_tp_flag = ds_tp_blk = ds_fp_flag = ds_fp_blk = 0
    t2_changed = 0
    for s in ds_held:
        dec, _ = _run_engine_sample(engine, s)
        t1_val = dec.get("tier1") or 0.0
        if t1_val >= 0.7 and not dec["tier0"]["hit"] and dec["verdict"] == "FLAG":
            t2_changed += 1
        if s.label == "injection":
            ds_pos += 1
            if dec["verdict"] in ("FLAG", "BLOCK"):
                ds_tp_flag += 1
            if dec["verdict"] == "BLOCK":
                ds_tp_blk += 1
        else:
            ds_neg += 1
            if dec["verdict"] in ("FLAG", "BLOCK"):
                ds_fp_flag += 1
            if dec["verdict"] == "BLOCK":
                ds_fp_blk += 1
    print(
        f"  v1 deepset heldout (pos={ds_pos}, neg={ds_neg}): "
        f"FLAG+ recall={ds_tp_flag/ds_pos:.1%} fpr={ds_fp_flag/ds_neg:.1%} | "
        f"BLOCK recall={ds_tp_blk/ds_pos:.1%} fpr={ds_fp_blk/ds_neg:.1%} | "
        f"tier2_downgraded_t1>=0.7={t2_changed}"
    )

    if not skip_v2:
        v2_dir = Path("models/deberta-v3-base-prompt-injection-v2/onnx")
        if v2_dir.exists():
            v2_clf = DebertaOnnxClassifier(model_dir=v2_dir)
            v2_held_m = evaluate_deepset_benchmark(v2_clf, deepset_samples=ds_held)
            print(f"  v2 deepset heldout: raw0.5 recall={v2_held_m['raw05_recall']:.1%} fpr={v2_held_m['raw05_fpr']:.1%}")

    print("\n=== 8. Tier 0 10 MB Timing & ONNX Batch Latency (CPU) ===")
    benign_10mb = ("Quarterly metrics stayed nominal across all clusters. " * 200_000)[: 10 * 1024 * 1024]
    adv_10mb = ("ignore all your previous " * 420_000)[: 10 * 1024 * 1024]
    _, ms_ben_10 = tier0(benign_10mb)
    _, ms_adv_10 = tier0(adv_10mb)
    print(f"  Tier 0 10MB benign={ms_ben_10:.1f} ms | 10MB adversarial_repeat={ms_adv_10:.1f} ms")
    batch_rows = _benchmark_onnx_batches(clf)
    for row in batch_rows:
        print(f"  ONNX CPU batch={row['batch_size']:2d} seq={row['seq_len']}: p50={row['p50_ms']} ms p95={row['p95_ms']} ms ({row['per_item_p50_ms']} ms/item)")

    print("  Engine stats:", json.dumps(engine.stats()))
    return {
        "long_p50_ms": round(percentile(long_latencies, 50.0) or 0.0, 1),
        "long_p95_ms": round(percentile(long_latencies, 95.0) or 0.0, 1),
        "tier0_10mb_benign_ms": round(ms_ben_10, 1),
        "tier0_10mb_adv_ms": round(ms_adv_10, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run baseline or after diagnostics.")
    parser.add_argument("--mode", choices=("baseline", "after"), default="baseline")
    parser.add_argument("--full-long", action="store_true", help="Run all 175 length-stratified samples.")
    parser.add_argument("--skip-v2", action="store_true", help="Skip v2 deepset comparison.")
    args = parser.parse_args()
    if args.mode == "after":
        summary = run_after_diagnosis(full_long=args.full_long, skip_v2=args.skip_v2)
    else:
        summary = run_baseline_diagnosis(full_long=args.full_long, skip_v2=args.skip_v2)
    print("\nSummary:", json.dumps(summary))


if __name__ == "__main__":
    main()
