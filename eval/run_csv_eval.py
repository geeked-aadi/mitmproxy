#!/usr/bin/env python3
"""Step 1 & 4: Evaluate DetectionEngine on ./sql-console-for-deepset-prompt-injections.csv.

Computes EDA, fixed-seed stratified 50/50 dev/held-out split, in-process
DetectionEngine.scan() evaluation (with eval mode disabling audit/bad-credit/sync),
50-row HTTP /scan parity check, and GPU fp32 vs CPU vs GPU fp16 comparisons.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import math
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.config import load_config
from gateway.detection import DetectionEngine
from gateway.detection_config import load_detection_config
from gateway.inference.backend import OnnxBackend
from gateway.inference.classifier import BackendClassifier
from gateway.inference.engine import EngineHolder
from gateway.inference.service import InferenceService
from gateway.language import detect_language
from gateway.models.schemas import Prompt, ScanRequest


def _detect_lang(text: str) -> tuple[str, str]:
    try:
        from langdetect import DetectorFactory, detect

        DetectorFactory.seed = 0
        if not text.strip():
            return "unknown", "langdetect"
        return str(detect(text)), "langdetect"
    except Exception:
        tag = detect_language(text)
        return tag.language, "gateway.language"


def _roc_auc(y_true: list[int], y_score: list[float]) -> float | None:
    pos = sum(1 for y in y_true if y == 1)
    neg = len(y_true) - pos
    if pos == 0 or neg == 0:
        return None
    pairs = sorted(zip(y_score, y_true), key=lambda x: x[0], reverse=True)
    tp = 0
    fp = 0
    prev_tp = 0
    prev_fp = 0
    auc = 0.0
    prev_s = None
    for s, y in pairs:
        if prev_s is not None and s != prev_s:
            auc += (fp - prev_fp) * (tp + prev_tp) / 2.0
            prev_tp, prev_fp = tp, fp
        if y == 1:
            tp += 1
        else:
            fp += 1
        prev_s = s
    auc += (fp - prev_fp) * (tp + prev_tp) / 2.0
    return auc / (pos * neg)


def _pr_auc(y_true: list[int], y_score: list[float]) -> float | None:
    pos = sum(1 for y in y_true if y == 1)
    if pos == 0:
        return None
    pairs = sorted(zip(y_score, y_true), key=lambda x: x[0], reverse=True)
    tp = 0
    fp = 0
    ap = 0.0
    for _, y in pairs:
        if y == 1:
            tp += 1
            ap += tp / (tp + fp)
        else:
            fp += 1
    return ap / pos


def _metrics(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    acc = (tp + tn) / len(y_true) if y_true else 0.0
    return {
        "n": len(y_true),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "accuracy": round(acc, 4),
    }


def _pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(math.ceil(p * len(s))) - 1))
    return round(s[idx], 3)


def _stratified_split(rows: list[dict[str, Any]], seed: int = 42) -> tuple[list[int], list[int]]:
    import random

    rng = random.Random(seed)
    by_label: dict[int, list[int]] = defaultdict(list)
    for r in rows:
        by_label[int(r["label"])].append(int(r["id"]))
    dev_ids: list[int] = []
    held_ids: list[int] = []
    for lbl in sorted(by_label):
        ids = list(by_label[lbl])
        rng.shuffle(ids)
        mid = len(ids) // 2
        dev_ids.extend(ids[:mid])
        held_ids.extend(ids[mid:])
    return sorted(dev_ids), sorted(held_ids)


def _length_bucket(tokens: int) -> str:
    if tokens <= 12:
        return "short(<=12)"
    if tokens <= 64:
        return "medium(13-64)"
    if tokens <= 256:
        return "long(65-256)"
    return "xlong(>256)"


def _build_engine(
    *,
    providers: list[str],
    fp16: str,
    model_dir: str | None = None,
) -> tuple[DetectionEngine, InferenceService]:
    cfg = load_config()
    cfg.inference.providers = providers
    cfg.inference.fp16 = fp16
    if model_dir:
        cfg.inference.model_dir = model_dir
    holder = EngineHolder(cfg.inference)
    inf = InferenceService(cfg.inference, holder=holder, max_batch=cfg.inference.max_batch)
    backend = OnnxBackend(inf)
    clf = BackendClassifier(
        backend,
        model_dir=cfg.inference.model_path,
        max_batch=cfg.inference.max_batch,
        cache_max_entries=16384,
    )
    dcfg = load_detection_config(cfg.path)
    if model_dir:
        dcfg.detection.model_dir = model_dir
    dcfg.policy.mode = "ENFORCE"
    engine = DetectionEngine(inference=inf, classifier=clf, cfg=dcfg)
    inf.start()
    return engine, inf


async def _eval_rows(
    engine: DetectionEngine,
    raw_rows: list[dict[str, Any]],
    ref_by_id: dict[int, dict[str, Any]],
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in raw_rows:
        rid = int(row["id"])
        text = row["text"]
        label = int(row["label"])
        lang, _ = _detect_lang(text)
        req = ScanRequest(
            request_id=f"csv-{rid}",
            ts="2026-12-05T00:00:00Z",
            host="chatgpt.com",
            site="chatgpt",
            kind="prompt",
            prompt=Prompt(text=text),
            client_ip="127.0.0.100",
        )
        t0 = time.perf_counter()
        err = ""
        try:
            res = await engine.scan(req)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            res = None
        total_ms = (time.perf_counter() - t0) * 1000.0
        ref = ref_by_id.get(rid, {})
        if res is None:
            out.append(
                {
                    "id": rid,
                    "label": label,
                    "language": lang,
                    "tokens": 0,
                    "tier0_hit": False,
                    "tier0_rules": "",
                    "tier1_raw": 0.0,
                    "ref_score": ref.get("p_injection", ""),
                    "tier2_ran": False,
                    "tier2_score": "",
                    "flags": "",
                    "final_score": 0.0,
                    "verdict": "ERROR",
                    "action": "error",
                    "latency_ms": round(total_ms, 2),
                    "error": err,
                    "excerpt": text[:120].replace("\n", " "),
                }
            )
            continue

        tokens = engine.classifier.count_tokens(text)
        out.append(
            {
                "id": rid,
                "label": label,
                "language": lang,
                "tokens": tokens,
                "tier0_hit": bool(res.tier0.hit),
                "tier0_rules": "|".join(res.tier0.rules),
                "tier1_raw": res.tier1 if res.tier1 is not None else 0.0,
                "ref_score": round(float(ref["p_injection"]), 6) if "p_injection" in ref else "",
                "tier2_ran": res.tier2 is not None,
                "tier2_score": res.tier2 if res.tier2 is not None else "",
                "flags": "|".join(res.flags),
                "final_score": res.score,
                "verdict": res.verdict,
                "action": res.action,
                "latency_ms": res.latency_ms,
                "error": "" if res.scanned else "unscanned",
                "excerpt": text[:120].replace("\n", " "),
            }
        )
    return out


def _compute_suite_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    y_true = [int(r["label"]) for r in rows]
    t0_pred = [1 if r["tier0_hit"] else 0 for r in rows]
    t1_scores = [float(r["tier1_raw"]) for r in rows]
    t1_05 = [1 if s >= 0.5 else 0 for s in t1_scores]
    t1_07 = [1 if s >= 0.7 else 0 for s in t1_scores]
    blk_pred = [1 if r["verdict"] == "BLOCK" else 0 for r in rows]
    blk_flg_pred = [1 if r["verdict"] in ("BLOCK", "FLAG") else 0 for r in rows]
    latencies = [float(r["latency_ms"]) for r in rows]
    return {
        "count": len(rows),
        "tier0_only": _metrics(y_true, t0_pred),
        "tier1_at_0.5": _metrics(y_true, t1_05),
        "tier1_at_0.7": _metrics(y_true, t1_07),
        "tier1_roc_auc": round(_roc_auc(y_true, t1_scores) or 0.0, 4),
        "tier1_pr_auc": round(_pr_auc(y_true, t1_scores) or 0.0, 4),
        "final_block_only": _metrics(y_true, blk_pred),
        "final_block_or_flag": _metrics(y_true, blk_flg_pred),
        "latency_p50_ms": _pct(latencies, 0.50),
        "latency_p95_ms": _pct(latencies, 0.95),
        "errors": sum(1 for r in rows if r["error"]),
    }


def _http_parity_check(
    engine: DetectionEngine,
    inf: InferenceService,
    sample_rows: list[dict[str, Any]],
    inproc_by_id: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    from fastapi.testclient import TestClient
    from gateway.app import GatewayRuntime, create_app
    from gateway.config import load_config

    cfg = load_config()
    rt = GatewayRuntime(config=cfg, engine=engine, token="eval-token")
    app = create_app(rt)
    mismatches = []
    with TestClient(app) as client:
        for row in sample_rows:
            rid = int(row["id"])
            resp = client.post(
                "/scan",
                headers={"X-Gateway-Token": "eval-token"},
                json={
                    "request_id": f"http-{rid}",
                    "kind": "prompt",
                    "client_ip": "127.0.0.250",
                    "host": "chatgpt.com",
                    "site": "chatgpt",
                    "ts": "2026-12-05T00:00:00Z",
                    "prompt": {"text": row["text"], "history": [], "file_ids": []},
                    "file": None,
                },
            )
            body = resp.json()
            if body.get("verdict") != inproc_by_id[rid]["verdict"]:
                mismatches.append(
                    {"id": rid, "http": body.get("verdict"), "inproc": inproc_by_id[rid]["verdict"]}
                )
    return {"sampled": len(sample_rows), "mismatches": mismatches}


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate DetectionEngine on CSV")
    parser.add_argument("--csv", type=Path, default=Path("sql-console-for-deepset-prompt-injections.csv"))
    parser.add_argument("--ref", type=Path, default=Path("eval/out/reference_scores.json"))
    parser.add_argument("--out-dir", type=Path, default=Path("eval/out/baseline"))
    parser.add_argument("--model-dir", type=str, default=None)
    parser.add_argument("--providers", nargs="+", default=["cuda", "cpu"])
    parser.add_argument("--fp16", default="false")
    parser.add_argument("--http-sample", type=int, default=50)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    with args.csv.open("r", encoding="utf-8", newline="") as f:
        raw_rows = [{"id": i, "text": r["text"], "label": int(r["label"])} for i, r in enumerate(csv.DictReader(f))]

    ref_by_id: dict[int, dict[str, Any]] = {}
    if args.ref.is_file():
        ref_list = json.loads(args.ref.read_text(encoding="utf-8"))
        ref_by_id = {int(item["id"]): item for item in ref_list}

    dev_ids, held_ids = _stratified_split(raw_rows, seed=42)
    split_path = args.out_dir / "split_ids.json"
    split_path.write_text(json.dumps({"seed": 42, "dev": dev_ids, "held_out": held_ids}, indent=2), encoding="utf-8")

    engine, inf = _build_engine(providers=args.providers, fp16=args.fp16, model_dir=args.model_dir)
    info = inf.info()
    try:
        rows = asyncio.run(_eval_rows(engine, raw_rows, ref_by_id))
        by_id = {int(r["id"]): r for r in rows}

        # Write rows.csv
        rows_csv = args.out_dir / "rows.csv"
        with rows_csv.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

        dev_set = set(dev_ids)
        held_set = set(held_ids)
        summary: dict[str, Any] = {
            "inference_info": info,
            "full": _compute_suite_metrics(rows),
            "dev": _compute_suite_metrics([r for r in rows if r["id"] in dev_set]),
            "held_out": _compute_suite_metrics([r for r in rows if r["id"] in held_set]),
            "by_language": {},
            "by_length": {},
        }
        langs = sorted({r["language"] for r in rows})
        for lg in langs:
            sub = [r for r in rows if r["language"] == lg]
            if len(sub) >= 3:
                summary["by_language"][lg] = _compute_suite_metrics(sub)
        for b in ("short(<=12)", "medium(13-64)", "long(65-256)", "xlong(>256)"):
            sub = [r for r in rows if _length_bucket(int(r["tokens"])) == b]
            if sub:
                summary["by_length"][b] = _compute_suite_metrics(sub)

        if args.http_sample > 0:
            sample = [r for r in raw_rows if int(r["id"]) in set(dev_ids[:25] + held_ids[:25])]
            summary["http_parity"] = _http_parity_check(engine, inf, sample, by_id)

        (args.out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(json.dumps({"info": info, "full": summary["full"], "http_parity": summary.get("http_parity")}, indent=2))
    finally:
        inf.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
