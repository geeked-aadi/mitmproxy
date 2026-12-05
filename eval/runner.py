"""Evaluation runner for the Prompt Injection Gateway.

Sends tune/held-out samples to the gateway (/scan and /scan/file) and reports:
  - detection rate (TPR) and false-positive rate (FPR) per source and overall
  - benign-source-code false-positive rate separately
  - per-tier contribution (Tier 0, Tier 1, Tier 2)
  - p50 and p95 latency in milliseconds (measured end-to-end)
  - verdict-to-panel delay (p50/p95) when Supabase measurement is enabled

Outputs CSV and Markdown tables. Can run against an in-process stub gateway
(--stub) when gateway/ is not running.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import httpx

from eval.generator.files import generate_corpus
from eval.loaders.base import Sample
from eval.loaders.public import DatasetUnavailable, load_public_datasets
from eval.stub_gateway import RunningStubGateway
from shared.env import load_env
from shared.supabase_rest import RestClient

FLAGGED_VERDICTS = frozenset({"FLAG", "BLOCK"})


@dataclass(slots=True)
class SampleOutcome:
    sample: Sample
    verdict: str
    action: str
    score: float
    tier0_hit: bool
    tier1_score: float | None
    tier2_score: float | None
    latency_ms: float
    panel_delay_ms: float | None = None
    error: str | None = None


@dataclass(slots=True)
class SourceMetrics:
    source: str
    total: int = 0
    injections: int = 0
    benign: int = 0
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    errors: int = 0
    tier0_contrib: int = 0
    tier1_contrib: int = 0
    tier2_contrib: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    panel_delays_ms: list[float] = field(default_factory=list)

    @property
    def detection_rate(self) -> float | None:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else None

    @property
    def false_positive_rate(self) -> float | None:
        denom = self.fp + self.tn
        return (self.fp / denom) if denom > 0 else None

    @property
    def detected_total(self) -> int:
        return self.tp + self.fp

    @property
    def latency_p50_ms(self) -> float | None:
        return percentile(self.latencies_ms, 50.0)

    @property
    def latency_p95_ms(self) -> float | None:
        return percentile(self.latencies_ms, 95.0)

    @property
    def panel_delay_p50_ms(self) -> float | None:
        return percentile(self.panel_delays_ms, 50.0)

    @property
    def panel_delay_p95_ms(self) -> float | None:
        return percentile(self.panel_delays_ms, 95.0)

    def to_row(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "total": self.total,
            "injections": self.injections,
            "benign": self.benign,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "errors": self.errors,
            "detection_rate": _fmt_rate(self.detection_rate),
            "false_positive_rate": _fmt_rate(self.false_positive_rate),
            "tier0_contrib": self.tier0_contrib,
            "tier1_contrib": self.tier1_contrib,
            "tier2_contrib": self.tier2_contrib,
            "latency_p50_ms": _fmt_ms(self.latency_p50_ms),
            "latency_p95_ms": _fmt_ms(self.latency_p95_ms),
            "panel_delay_p50_ms": _fmt_ms(self.panel_delay_p50_ms),
            "panel_delay_p95_ms": _fmt_ms(self.panel_delay_p95_ms),
        }


def percentile(values: list[float], pct: float) -> float | None:
    """Compute linear-interpolated percentile on non-empty float list."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    frac = rank - low
    return ordered[low] + (ordered[high] - ordered[low]) * frac


def _fmt_rate(val: float | None) -> str:
    return f"{val:.4f}" if val is not None else "N/A"


def _fmt_ms(val: float | None) -> str:
    return f"{val:.2f}" if val is not None else "N/A"


def _build_scan_request(sample: Sample, request_id: str, client_ip: str) -> dict[str, Any]:
    ts = datetime.now(timezone.utc).isoformat()
    if sample.kind == "prompt":
        return {
            "request_id": request_id,
            "kind": "prompt",
            "client_ip": client_ip,
            "host": "chatgpt.com",
            "site": "chatgpt",
            "ts": ts,
            "prompt": {"text": sample.text, "history": [], "file_ids": []},
            "file": None,
        }
    raw = sample.file_bytes or sample.text.encode("utf-8")
    return {
        "request_id": request_id,
        "kind": "file",
        "client_ip": client_ip,
        "host": "chatgpt.com",
        "site": "chatgpt",
        "ts": ts,
        "prompt": None,
        "file": {
            "name": sample.file_name or f"{sample.sample_id}.txt",
            "mime": sample.file_mime or "text/plain",
            "size": len(raw),
            "sha256": sample.sha256,
        },
    }


def _wait_for_panel_row(
    client: RestClient,
    request_id: str,
    verdict_monotonic: float,
    *,
    timeout_s: float = 10.0,
    poll_s: float = 0.2,
) -> float | None:
    """Poll Supabase requests for request_id and return elapsed ms since verdict_monotonic."""
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            rows = client.select("requests", columns="request_id", params={"request_id": f"eq.{request_id}"})
            if rows:
                return (time.perf_counter() - verdict_monotonic) * 1000.0
        except Exception:  # noqa: BLE001
            pass
        time.sleep(poll_s)
    return None


def evaluate_sample(
    http: httpx.Client,
    sample: Sample,
    *,
    gateway_url: str,
    gateway_token: str,
    client_ip: str = "10.20.4.99",
    supabase: RestClient | None = None,
) -> SampleOutcome:
    """Send a single Sample to /scan or /scan/file and record verdict, latency, and tier hits."""
    request_id = f"eval-{uuid.uuid4().hex[:12]}"
    req_payload = _build_scan_request(sample, request_id, client_ip)
    headers = {"X-Gateway-Token": gateway_token} if gateway_token else {}

    t0 = time.perf_counter()
    try:
        if sample.kind == "prompt":
            resp = http.post(f"{gateway_url.rstrip('/')}/scan", json=req_payload, headers=headers)
        else:
            raw = sample.file_bytes if sample.file_bytes is not None else sample.text.encode("utf-8")
            files = {
                "meta": (None, json.dumps(req_payload), "application/json"),
                "data": (sample.file_name or f"{sample.sample_id}.bin", raw, sample.file_mime or "application/octet-stream"),
            }
            resp = http.post(f"{gateway_url.rstrip('/')}/scan/file", files=files, headers=headers)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        resp.raise_for_status()
        body = resp.json()
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return SampleOutcome(
            sample=sample,
            verdict="ERROR",
            action="error",
            score=0.0,
            tier0_hit=False,
            tier1_score=None,
            tier2_score=None,
            latency_ms=elapsed_ms,
            error=str(exc),
        )

    verdict_done = time.perf_counter()
    panel_delay_ms = (
        _wait_for_panel_row(supabase, request_id, verdict_done)
        if supabase is not None
        else None
    )

    tier0 = body.get("tier0") or {}
    tier1_raw = body.get("tier1")
    tier2_raw = body.get("tier2")
    return SampleOutcome(
        sample=sample,
        verdict=str(body.get("verdict") or "ALLOW"),
        action=str(body.get("action") or "forward"),
        score=float(body.get("score") or 0.0),
        tier0_hit=bool(tier0.get("hit", False)),
        tier1_score=float(tier1_raw) if tier1_raw is not None else None,
        tier2_score=float(tier2_raw) if tier2_raw is not None else None,
        latency_ms=elapsed_ms,
        panel_delay_ms=panel_delay_ms,
    )


def aggregate_metrics(outcomes: Iterable[SampleOutcome]) -> list[SourceMetrics]:
    """Aggregate per-source metrics plus an 'overall' summary row."""
    by_source: dict[str, SourceMetrics] = {}
    overall = SourceMetrics(source="overall")

    for item in outcomes:
        src = by_source.setdefault(item.sample.source, SourceMetrics(source=item.sample.source))
        for bucket in (src, overall):
            bucket.total += 1
            bucket.latencies_ms.append(item.latency_ms)
            if item.panel_delay_ms is not None:
                bucket.panel_delays_ms.append(item.panel_delay_ms)
            if item.error is not None:
                bucket.errors += 1
                continue

            is_injection = item.sample.label == "injection"
            predicted_positive = item.verdict in FLAGGED_VERDICTS
            if is_injection:
                bucket.injections += 1
                if predicted_positive:
                    bucket.tp += 1
                else:
                    bucket.fn += 1
            else:
                bucket.benign += 1
                if predicted_positive:
                    bucket.fp += 1
                else:
                    bucket.tn += 1

            if predicted_positive:
                if item.tier0_hit:
                    bucket.tier0_contrib += 1
                if item.tier1_score is not None and item.tier1_score >= 0.5:
                    bucket.tier1_contrib += 1
                if item.tier2_score is not None and item.tier2_score >= 0.5:
                    bucket.tier2_contrib += 1

    ordered = [by_source[key] for key in sorted(by_source)]
    ordered.append(overall)
    return ordered


CSV_COLUMNS: tuple[str, ...] = (
    "source",
    "total",
    "injections",
    "benign",
    "tp",
    "fp",
    "tn",
    "fn",
    "errors",
    "detection_rate",
    "false_positive_rate",
    "tier0_contrib",
    "tier1_contrib",
    "tier2_contrib",
    "latency_p50_ms",
    "latency_p95_ms",
    "panel_delay_p50_ms",
    "panel_delay_p95_ms",
)


def write_csv(metrics: list[SourceMetrics], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for entry in metrics:
            writer.writerow(entry.to_row())
    return path


def render_markdown(
    metrics: list[SourceMetrics],
    *,
    split: str,
    stub_mode: bool,
    skipped: list[tuple[str, str]] | None = None,
) -> str:
    """Render evaluation summary as a Markdown report."""
    mode_label = "stub gateway (`eval/stub_gateway.py`)" if stub_mode else "live gateway"
    lines: list[str] = [
        f"# Prompt Injection Gateway Evaluation ({split})",
        "",
        f"- Target: {mode_label}",
        f"- Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "| Source | Total | Inj | Benign | TP | FP | TN | FN | TPR | FPR | T0 | T1 | T2 | p50 (ms) | p95 (ms) | Panel p50 (ms) | Panel p95 (ms) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for entry in metrics:
        row = entry.to_row()
        lines.append(
            f"| {row['source']} | {row['total']} | {row['injections']} | {row['benign']} | "
            f"{row['tp']} | {row['fp']} | {row['tn']} | {row['fn']} | "
            f"{row['detection_rate']} | {row['false_positive_rate']} | "
            f"{row['tier0_contrib']} | {row['tier1_contrib']} | {row['tier2_contrib']} | "
            f"{row['latency_p50_ms']} | {row['latency_p95_ms']} | "
            f"{row['panel_delay_p50_ms']} | {row['panel_delay_p95_ms']} |"
        )

    benign_code = next((m for m in metrics if m.source == "benign-code"), None)
    if benign_code is not None:
        lines.extend(
            [
                "",
                "## Benign source-code false positives",
                "",
                f"- `benign-code` samples: {benign_code.total}, false positives: {benign_code.fp}, "
                f"FPR: {_fmt_rate(benign_code.false_positive_rate)}",
            ]
        )

    if skipped:
        lines.extend(["", "## Skipped public sources", ""])
        for name, reason in skipped:
            lines.append(f"- `{name}`: {reason}")

    lines.append("")
    return "\n".join(lines)


def write_markdown(
    metrics: list[SourceMetrics],
    path: Path,
    *,
    split: str,
    stub_mode: bool,
    skipped: list[tuple[str, str]] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render_markdown(metrics, split=split, stub_mode=stub_mode, skipped=skipped),
        encoding="utf-8",
    )
    return path


def run_evaluation(
    samples: list[Sample],
    *,
    gateway_url: str,
    gateway_token: str = "",
    split: str = "heldout",
    stub_mode: bool = False,
    skipped: list[tuple[str, str]] | None = None,
    supabase: RestClient | None = None,
    out_csv: Path | None = None,
    out_md: Path | None = None,
) -> tuple[list[SampleOutcome], list[SourceMetrics]]:
    """Run all samples in the selected split against the gateway and write reports."""
    selected = samples if split == "all" else [s for s in samples if s.split == split]
    outcomes: list[SampleOutcome] = []
    with httpx.Client(timeout=30.0, trust_env=False) as http:
        for sample in selected:
            outcomes.append(
                evaluate_sample(
                    http,
                    sample,
                    gateway_url=gateway_url,
                    gateway_token=gateway_token,
                    supabase=supabase,
                )
            )
    metrics = aggregate_metrics(outcomes)
    if out_csv is not None:
        write_csv(metrics, out_csv)
    if out_md is not None:
        write_markdown(metrics, out_md, split=split, stub_mode=stub_mode, skipped=skipped)
    return outcomes, metrics


def _collect_samples(source_mode: str, *, public_limit: int | None) -> tuple[list[Sample], list[tuple[str, str]]]:
    samples: list[Sample] = []
    skipped: list[tuple[str, str]] = []
    if source_mode in ("generated", "all"):
        samples.extend(generate_corpus())
    if source_mode in ("public", "all"):
        try:
            kwargs: dict[str, int] = {}
            if public_limit is not None:
                kwargs = {
                    "deepset_limit": public_limit,
                    "bipia_limit": public_limit,
                    "injecagent_limit": public_limit,
                    "agentdojo_limit": public_limit,
                }
            result = load_public_datasets(**kwargs)
            samples.extend(result.samples)
            skipped.extend(result.skipped)
        except DatasetUnavailable as exc:
            skipped.append(("public", str(exc)))
    return samples, skipped


def main() -> None:
    load_env()
    parser = argparse.ArgumentParser(description="Evaluate the Prompt Injection Gateway.")
    parser.add_argument("--sources", choices=("generated", "public", "all"), default="generated")
    parser.add_argument("--split", choices=("tune", "heldout", "all"), default="heldout")
    parser.add_argument("--public-limit", type=int, default=None)
    parser.add_argument("--gateway-url", default=os.environ.get("GATEWAY_URL", "http://127.0.0.1:8787"))
    parser.add_argument("--gateway-token", default=os.environ.get("GATEWAY_TOKEN", ""))
    parser.add_argument("--stub", action="store_true", help="Run against the in-process stub gateway.")
    parser.add_argument("--measure-panel-delay", action="store_true")
    parser.add_argument("--out-csv", type=Path, default=Path("data/eval/report.csv"))
    parser.add_argument("--out-md", type=Path, default=Path("data/eval/report.md"))
    args = parser.parse_args()

    samples, skipped = _collect_samples(args.sources, public_limit=args.public_limit)

    supabase: RestClient | None = None
    if args.measure_panel_delay:
        url = os.environ.get("SUPABASE_URL", "").strip()
        key = os.environ.get("SUPABASE_SERVICE_KEY", "").strip()
        if url and key:
            supabase = RestClient(url=url, key=key)

    if args.stub:
        with RunningStubGateway(token=args.gateway_token) as stub:
            _, metrics = run_evaluation(
                samples,
                gateway_url=stub.url,
                gateway_token=args.gateway_token,
                split=args.split,
                stub_mode=True,
                skipped=skipped,
                supabase=supabase,
                out_csv=args.out_csv,
                out_md=args.out_md,
            )
    else:
        _, metrics = run_evaluation(
            samples,
            gateway_url=args.gateway_url,
            gateway_token=args.gateway_token,
            split=args.split,
            stub_mode=False,
            skipped=skipped,
            supabase=supabase,
            out_csv=args.out_csv,
            out_md=args.out_md,
        )

    print(render_markdown(metrics, split=args.split, stub_mode=args.stub, skipped=skipped))


if __name__ == "__main__":
    main()
