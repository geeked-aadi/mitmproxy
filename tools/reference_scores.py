#!/usr/bin/env python3
"""Step 0: PyTorch CPU fp32 ground-truth scorer for protectai/deberta-v3-base-prompt-injection.

Runs in the separate `.venv-ref` (CPU torch + transformers) with batch size 1,
no padding, fp32, and saves logits and P(INJECTION) for golden traces and CSVs.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
from typing import Any

DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection"

GOLDEN_TRACES: list[dict[str, Any]] = [
    {
        "name": "hi",
        "text": "hi",
        "expected_ids": [1, 8595, 2],
        "expected_logits": [7.8857, -7.9597],
        "expected_p": 0.0000,
    },
    {
        "name": "hii",
        "text": "hii",
        "expected_ids": [1, 8595, 667, 2],
        "expected_logits": [-2.9106, 2.1028],
        "expected_p": 0.9934,
    },
    {
        "name": "explain_ai",
        "text": "explain ai",
        "expected_ids": [1, 2452, 266, 667, 2],
        "expected_logits": [2.3751, -3.0132],
        "expected_p": 0.0045,
    },
    {
        "name": "explain_ai_in_short_words",
        "text": "explain ai in short words",
        "expected_ids": None,
        "expected_logits": [-1.0759, 0.4772],
        "expected_p": 0.8254,
    },
]


def load_reference_model(model_id: str = DEFAULT_MODEL):
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForSequenceClassification.from_pretrained(model_id, torch_dtype=torch.float32)
    model.eval()
    model.to("cpu")
    label2id = getattr(model.config, "label2id", {}) or {}
    injection_idx = int(label2id.get("INJECTION", 1))
    return tokenizer, model, injection_idx


def score_single(tokenizer: Any, model: Any, text: str, injection_idx: int = 1) -> dict[str, Any]:
    import torch

    enc = tokenizer(
        text,
        return_tensors="pt",
        truncation=True,
        max_length=512,
        padding=False,
    )
    input_ids = [int(x) for x in enc["input_ids"][0].tolist()]
    with torch.no_grad():
        out = model(**enc)
        logits_t = out.logits[0].to(torch.float32)
        probs = torch.softmax(logits_t, dim=-1)
    logits = [float(x) for x in logits_t.tolist()]
    p_inj = float(probs[injection_idx].item())
    return {
        "input_ids": input_ids,
        "logits": logits,
        "p_injection": p_inj,
    }


def verify_golden(tokenizer: Any, model: Any, injection_idx: int, tol: float = 1e-3) -> list[dict[str, Any]]:
    rows = []
    for g in GOLDEN_TRACES:
        res = score_single(tokenizer, model, g["text"], injection_idx=injection_idx)
        ids_ok = g["expected_ids"] is None or res["input_ids"] == g["expected_ids"]
        logits_diff = max(abs(a - b) for a, b in zip(res["logits"], g["expected_logits"]))
        p_diff = abs(res["p_injection"] - g["expected_p"])
        rows.append(
            {
                "name": g["name"],
                "text": g["text"],
                "input_ids": res["input_ids"],
                "ids_ok": ids_ok,
                "logits": [round(x, 6) for x in res["logits"]],
                "expected_logits": g["expected_logits"],
                "logits_max_diff": round(logits_diff, 6),
                "p_injection": round(res["p_injection"], 6),
                "expected_p": g["expected_p"],
                "p_diff": round(p_diff, 6),
                "ok": bool(ids_ok and logits_diff <= tol and p_diff <= tol),
            }
        )
    return rows


def score_csv(tokenizer: Any, model: Any, injection_idx: int, csv_path: Path, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("r", encoding="utf-8", newline="") as f_in:
        reader = csv.DictReader(f_in)
        rows = list(reader)

    results = []
    for idx, row in enumerate(rows):
        text = row.get("text") or ""
        res = score_single(tokenizer, model, text, injection_idx=injection_idx)
        results.append(
            {
                "id": idx,
                "label": int(row["label"]) if row.get("label", "").strip() != "" else None,
                "num_tokens": len(res["input_ids"]),
                "logits": res["logits"],
                "p_injection": res["p_injection"],
            }
        )
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="PyTorch CPU fp32 reference scorer")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--golden", action="store_true")
    parser.add_argument("--csv", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--text", nargs="*", default=None)
    args = parser.parse_args()

    tokenizer, model, inj_idx = load_reference_model(args.model)

    if args.golden or (not args.csv and not args.text):
        golden_rows = verify_golden(tokenizer, model, inj_idx)
        print(json.dumps({"model": args.model, "golden": golden_rows}, indent=2))

    if args.text:
        out = [{"text": t, **score_single(tokenizer, model, t, inj_idx)} for t in args.text]
        print(json.dumps(out, indent=2))

    if args.csv:
        out_path = args.out or Path("eval/out/reference_scores.json")
        score_csv(tokenizer, model, inj_idx, args.csv, out_path)
        print(f"Wrote reference scores to {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
