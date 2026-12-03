"""Flow-replay regression harness for HAR and mitmproxy (.mitm) fixture files."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

from mitmproxy import http
from mitmproxy.io import FlowReader

from proxy.adapters.registry import AdapterRegistry
from proxy.models import VerdictDirective, format_flagged_reply


@dataclass(slots=True)
class SiteReplayStats:
    """Per-site replay metrics."""

    matched: int = 0
    parsed_ok: int = 0
    parse_failed: int = 0
    synthetic_total: int = 0
    synthetic_valid: int = 0
    upload_errors_total: int = 0
    upload_errors_valid: int = 0
    upload_ids_extracted: int = 0
    errors: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ReplayReport:
    """Aggregate replay harness metrics across all replayed flows."""

    files_replayed: list[str] = field(default_factory=list)
    total_flows: int = 0
    matched_flows: int = 0
    parsed_ok: int = 0
    parse_failed: int = 0
    synthetic_total: int = 0
    synthetic_valid: int = 0
    upload_errors_total: int = 0
    upload_errors_valid: int = 0
    per_site: dict[str, SiteReplayStats] = field(default_factory=dict)

    @property
    def parse_share(self) -> float:
        return (self.parsed_ok / self.matched_flows) if self.matched_flows else 0.0

    @property
    def synthetic_share(self) -> float:
        return (self.synthetic_valid / self.synthetic_total) if self.synthetic_total else 0.0

    @property
    def upload_error_share(self) -> float:
        return (
            (self.upload_errors_valid / self.upload_errors_total)
            if self.upload_errors_total
            else 1.0
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "files_replayed": self.files_replayed,
            "total_flows": self.total_flows,
            "matched_flows": self.matched_flows,
            "parsed_ok": self.parsed_ok,
            "parse_failed": self.parse_failed,
            "parse_share": round(self.parse_share, 4),
            "synthetic_total": self.synthetic_total,
            "synthetic_valid": self.synthetic_valid,
            "synthetic_share": round(self.synthetic_share, 4),
            "upload_errors_total": self.upload_errors_total,
            "upload_errors_valid": self.upload_errors_valid,
            "upload_error_share": round(self.upload_error_share, 4),
            "per_site": {k: asdict(v) for k, v in self.per_site.items()},
        }


def load_flows_from_file(path: Path) -> list[http.HTTPFlow]:
    """Load HTTPFlows from a .mitm or .har file via mitmproxy FlowReader."""
    flows: list[http.HTTPFlow] = []
    with path.open("rb") as fh:
        reader = FlowReader(fh)
        for flow in reader.stream():
            if isinstance(flow, http.HTTPFlow):
                flows.append(flow)
    return flows


def replay_flows(
    paths: Iterable[Path],
    registry: AdapterRegistry | None = None,
) -> ReplayReport:
    """Replay flows through all registered adapters and validate parsing + synthetic replies."""
    reg = registry or AdapterRegistry()
    report = ReplayReport()
    site_stats: dict[str, SiteReplayStats] = defaultdict(SiteReplayStats)
    expected_phrase = format_flagged_reply("replay verification")

    for path in sorted(paths):
        report.files_replayed.append(str(path))
        flows = load_flows_from_file(path)
        for idx, flow in enumerate(flows):
            report.total_flows += 1
            adapter = reg.match(flow)
            if adapter is None:
                continue

            report.matched_flows += 1
            stats = site_stats[adapter.site]
            stats.matched += 1

            try:
                items = adapter.parse(flow)
            except Exception as exc:
                report.parse_failed += 1
                stats.parse_failed += 1
                stats.errors.append(f"{path.name}#{idx}: parse exception: {exc}")
                continue

            if not items:
                report.parse_failed += 1
                stats.parse_failed += 1
                stats.errors.append(f"{path.name}#{idx}: parse returned empty list")
                continue

            report.parsed_ok += 1
            stats.parsed_ok += 1

            directive = VerdictDirective(
                verdict="BLOCK",
                action="synthetic_reply",
                reason="replay verification",
                model=items[0].model,
                conversation_id=items[0].conversation_id,
            )

            if adapter.is_upload(flow):
                report.upload_errors_total += 1
                stats.upload_errors_total += 1
                err_resp = adapter.upload_error(directive, flow)
                if err_resp is not None and adapter.validate_reply(err_resp, flow):
                    report.upload_errors_valid += 1
                    stats.upload_errors_valid += 1
                else:
                    stats.errors.append(f"{path.name}#{idx}: invalid upload_error response")
                if flow.response is not None and flow.response.status_code < 400:
                    stats.upload_ids_extracted += len(adapter.extract_upload_file_ids(flow))
            else:
                report.synthetic_total += 1
                stats.synthetic_total += 1
                syn_resp = adapter.reply(directive, flow)
                if (
                    syn_resp is not None
                    and adapter.validate_reply(syn_resp, flow)
                    and expected_phrase in syn_resp.text
                ):
                    report.synthetic_valid += 1
                    stats.synthetic_valid += 1
                else:
                    stats.errors.append(f"{path.name}#{idx}: invalid synthetic reply response")

    report.per_site = dict(site_stats)
    return report


def discover_fixture_files(fixtures_dir: Path) -> list[Path]:
    """Return all .mitm and .har fixture files in fixtures_dir."""
    files: list[Path] = []
    for pattern in ("*.mitm", "*.har"):
        files.extend(fixtures_dir.glob(pattern))
    return sorted(files)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay HAR/.mitm flows against edge adapters.")
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=Path(__file__).resolve().parent / "fixtures",
        help="Directory containing .mitm and .har fixtures.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    args = parser.parse_args(argv)

    files = discover_fixture_files(args.fixtures)
    if not files:
        print(f"No .mitm or .har files found in {args.fixtures}", file=sys.stderr)
        return 2

    report = replay_flows(files)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            f"Replayed {report.total_flows} flows across {len(report.files_replayed)} files: "
            f"matched={report.matched_flows}, "
            f"parsed={report.parsed_ok}/{report.matched_flows} ({report.parse_share:.1%}), "
            f"synthetic_valid={report.synthetic_valid}/{report.synthetic_total} ({report.synthetic_share:.1%}), "
            f"upload_err_valid={report.upload_errors_valid}/{report.upload_errors_total} ({report.upload_error_share:.1%})"
        )
        for site, stats in sorted(report.per_site.items()):
            print(
                f"  [{site}] matched={stats.matched} parsed={stats.parsed_ok} "
                f"synthetic_valid={stats.synthetic_valid}/{stats.synthetic_total} "
                f"upload_err_valid={stats.upload_errors_valid}/{stats.upload_errors_total} "
                f"upload_ids={stats.upload_ids_extracted}"
            )
            for err in stats.errors:
                print(f"    ERROR: {err}")

    ok = (
        report.matched_flows > 0
        and report.parse_failed == 0
        and report.synthetic_valid == report.synthetic_total
        and report.upload_errors_valid == report.upload_errors_total
    )
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
