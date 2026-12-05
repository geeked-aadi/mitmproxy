"""List and reverse wrongful bad-credit events caused by classifier-only or unstable decisions.

This script inspects the local hash-chained audit log without modifying it,
identifies events whose ``bad_credit_delta > 0`` came solely from classifier /
unstable signals (no Tier 0, hidden-text, encoding-mismatch, unreadable/uncleared
file, or proxy-block signals), reports affected users, and optionally writes
idempotent compensating rows (``severity='reversal'``, negative ``delta``) to
``public.credit_events`` or a standalone compensation JSONL file.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any, Iterable, Mapping

from gateway.deberta import DebertaOnnxClassifier
from gateway.tier2 import Tier2Recheck
from shared.audit_chain import verify_file
from shared.env import load_env
from shared.supabase_rest import RestClient

DEFAULT_EVENTS_PATH = Path("data/audit/events.jsonl")
DEFAULT_COMPENSATION_JSONL = Path("data/audit/credit_reversals.jsonl")

_CLASSIFIER_ONLY_SIGNALS = frozenset({"classifier", "tier2-recheck", "source-trust", "baseline"})
_NON_CLASSIFIER_SIGNALS = frozenset({"encoding-mismatch", "uncleared-file", "unreadable-upload"})


@dataclass(frozen=True)
class ReversibleCreditCandidate:
    """One audited request whose bad_credit_delta came from classifier-only or unstable signals."""

    request_id: str
    ts: str
    client_ip: str
    user: str | None
    verdict: str
    delta: float
    recorded_total: float
    tier1: float | None
    tier2: float | None
    token_count: int | None
    unstable: bool
    classification: str
    stability_detail: str
    reason: str
    excerpt: str | None


def _is_classifier_only(record: Mapping[str, Any]) -> bool:
    t0 = record.get("tier0") or {}
    if t0.get("hit"):
        return False
    signal_names = {
        str(sig.get("name") or "")
        for sig in (record.get("signals") or [])
        if isinstance(sig, Mapping)
    }
    for name in signal_names:
        if name.startswith(("tier0:", "hidden-text:", "proxy:")):
            return False
        if name in _NON_CLASSIFIER_SIGNALS:
            return False
    if not signal_names:
        return False
    return bool(signal_names & {"classifier", "tier2-recheck"}) and signal_names <= _CLASSIFIER_ONLY_SIGNALS


def _assess_stability(
    record: Mapping[str, Any],
    *,
    tier2: Tier2Recheck | None,
    short_cutoff: int,
) -> tuple[int | None, bool, str, str]:
    excerpt = str(record.get("excerpt") or "").strip()
    t1 = record.get("tier1")
    t1_val = float(t1) if t1 is not None else 0.0
    if tier2 is None or not excerpt:
        return None, False, "classifier_only", "no excerpt or classifier available for perturbation check"

    tokens = tier2.classifier.count_tokens(excerpt)
    analysis = tier2.analyze_short_prompt(excerpt, tier1_score=t1_val, token_count=tokens)
    reasons: list[str] = []
    if analysis.surface_unstable:
        reasons.append(f"surface_min={analysis.min_surface_score:.4f}")
    if analysis.conversational_dropped:
        reasons.append(f"conv={analysis.conversational_score:.4f}")
    if tokens <= short_cutoff:
        reasons.append(f"short_tokens={tokens}<={short_cutoff}")

    if analysis.surface_unstable or analysis.conversational_dropped:
        return tokens, True, "unstable_classifier_only", "; ".join(reasons)
    if tokens <= short_cutoff:
        return tokens, True, "short_input_classifier_only", "; ".join(reasons)
    return tokens, False, "stable_classifier_only", (
        f"tokens={tokens}, surface_min={analysis.min_surface_score:.4f}, "
        f"conv={analysis.conversational_score:.4f}"
    )


def load_audit_records(events_path: str | Path) -> list[dict[str, Any]]:
    """Verify the chained audit log (without modifying it) and return parsed records."""
    path = Path(events_path)
    report = verify_file(path)
    if not report.ok:
        raise ValueError(
            f"Audit chain verification failed on {path}: "
            + "; ".join(f"line {b.line_number}: {b.reason}" for b in report.broken)
        )
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                records.append(json.loads(line))
    return records


def find_reversible_credit_events(
    records: Iterable[Mapping[str, Any]],
    *,
    tier2: Tier2Recheck | None = None,
    short_cutoff: int = 12,
    unstable_only: bool = False,
) -> tuple[list[ReversibleCreditCandidate], dict[str, dict[str, Any]]]:
    """Identify bad-credit events caused by classifier-only or unstable decisions."""
    candidates: list[ReversibleCreditCandidate] = []
    ip_totals: dict[str, dict[str, Any]] = {}

    for rec in records:
        ip = str(rec.get("client_ip") or "")
        user = rec.get("user")
        delta = float(rec.get("bad_credit_delta") or 0.0)
        entry = ip_totals.setdefault(
            ip,
            {
                "client_ip": ip,
                "user": user,
                "total_credited": 0.0,
                "last_bad_credit": 0.0,
                "credited_events": 0,
            },
        )
        if user and not entry["user"]:
            entry["user"] = user
        if "bad_credit" in rec and rec["bad_credit"] is not None:
            entry["last_bad_credit"] = float(rec["bad_credit"])
        if delta <= 0.0:
            continue

        entry["total_credited"] = round(entry["total_credited"] + delta, 3)
        entry["credited_events"] += 1

        if not _is_classifier_only(rec):
            continue

        tokens, is_unstable, classification, detail = _assess_stability(
            rec,
            tier2=tier2,
            short_cutoff=short_cutoff,
        )
        if unstable_only and not is_unstable:
            continue

        candidates.append(
            ReversibleCreditCandidate(
                request_id=str(rec.get("request_id") or ""),
                ts=str(rec.get("ts") or ""),
                client_ip=ip,
                user=str(user) if user else None,
                verdict=str(rec.get("verdict") or ""),
                delta=delta,
                recorded_total=float(rec.get("bad_credit") or 0.0),
                tier1=float(rec["tier1"]) if rec.get("tier1") is not None else None,
                tier2=float(rec["tier2"]) if rec.get("tier2") is not None else None,
                token_count=tokens,
                unstable=is_unstable,
                classification=classification,
                stability_detail=detail,
                reason=str(rec.get("reason") or ""),
                excerpt=str(rec["excerpt"]) if rec.get("excerpt") is not None else None,
            )
        )

    return candidates, ip_totals


def build_compensating_credit_events(
    candidates: Iterable[ReversibleCreditCandidate],
    ip_totals: Mapping[str, Mapping[str, Any]],
    *,
    now: datetime | None = None,
    existing_reversal_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Build compensating ``credit_events`` rows with negative deltas and running ``total_after``."""
    base_ts = now or datetime.now(timezone.utc)
    seen = set(existing_reversal_ids or set())
    running_by_ip: dict[str, float] = {
        ip: float(info.get("total_credited", info.get("last_bad_credit", 0.0)))
        for ip, info in ip_totals.items()
    }

    rows: list[dict[str, Any]] = []
    for idx, cand in enumerate(candidates):
        rev_id = f"reversal:{cand.request_id}"
        if rev_id in seen:
            continue
        seen.add(rev_id)

        current_total = running_by_ip.get(cand.client_ip, 0.0)
        new_total = round(max(0.0, current_total - cand.delta), 3)
        running_by_ip[cand.client_ip] = new_total
        row_ts = (base_ts + timedelta(milliseconds=idx)).isoformat().replace("+00:00", "Z")
        reason_snippet = cand.reason.replace("\n", " ")[:120]
        rows.append(
            {
                "request_id": rev_id,
                "reversed_request_id": cand.request_id,
                "ts": row_ts,
                "client_ip": cand.client_ip,
                "user": cand.user,
                "delta": round(-cand.delta, 3),
                "total_after": new_total,
                "severity": "reversal",
                "reason": (
                    f"Compensating credit reversal for {cand.request_id} "
                    f"[{cand.classification}; {cand.stability_detail}]: {reason_snippet}"
                ),
            }
        )
    return rows


def summarize_affected_users(
    candidates: Iterable[ReversibleCreditCandidate],
    ip_totals: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Summarize per-user / per-IP bad-credit impact before and after reversal."""
    refund_by_ip: dict[str, dict[str, Any]] = {}
    for cand in candidates:
        slot = refund_by_ip.setdefault(
            cand.client_ip,
            {
                "client_ip": cand.client_ip,
                "user": cand.user or (ip_totals.get(cand.client_ip, {}).get("user")),
                "reversible_events": 0,
                "unstable_events": 0,
                "refund_delta": 0.0,
            },
        )
        slot["reversible_events"] += 1
        if cand.unstable:
            slot["unstable_events"] += 1
        slot["refund_delta"] = round(slot["refund_delta"] + cand.delta, 3)

    summary: list[dict[str, Any]] = []
    for ip, slot in sorted(refund_by_ip.items()):
        info = ip_totals.get(ip, {})
        cumulative_total = float(info.get("total_credited", info.get("last_bad_credit", 0.0)))
        last_session_total = float(info.get("last_bad_credit", cumulative_total))
        after_total = round(max(0.0, cumulative_total - slot["refund_delta"]), 3)
        summary.append(
            {
                **slot,
                "before_total": cumulative_total,
                "last_session_total": last_session_total,
                "after_total": after_total,
            }
        )
    return summary


def write_reversals_jsonl(rows: Iterable[Mapping[str, Any]], out_path: str | Path) -> int:
    """Append unseen compensating credit_events rows to a standalone JSONL file."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    existing: set[str] = set()
    if path.exists():
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    existing.add(str(json.loads(line).get("request_id") or ""))

    written = 0
    with path.open("a", encoding="utf-8") as fh:
        for row in rows:
            req_id = str(row["request_id"])
            if req_id in existing:
                continue
            existing.add(req_id)
            fh.write(json.dumps(dict(row), ensure_ascii=False) + "\n")
            written += 1
    return written


def apply_reversals_sql(rows: Iterable[Mapping[str, Any]], dsn: str) -> int:
    """Idempotently insert compensating credit_events rows via direct Postgres connection."""
    rows_list = list(rows)
    if not rows_list:
        return 0
    try:
        import psycopg  # type: ignore[import-not-found]

        conn = psycopg.connect(dsn)
    except ModuleNotFoundError:
        import psycopg2  # type: ignore[import-not-found]

        conn = psycopg2.connect(dsn)

    inserted = 0
    sql = """
        insert into public.credit_events
            (request_id, reversed_request_id, ts, client_ip, "user", delta, total_after, severity, reason)
        values
            (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        on conflict (request_id) do nothing
    """
    with conn:
        with conn.cursor() as cur:
            for row in rows_list:
                cur.execute(
                    sql,
                    (
                        row["request_id"],
                        row["reversed_request_id"],
                        row["ts"],
                        row["client_ip"],
                        row["user"],
                        row["delta"],
                        row["total_after"],
                        row["severity"],
                        row["reason"],
                    ),
                )
                if cur.rowcount and cur.rowcount > 0:
                    inserted += cur.rowcount
    conn.close()
    return inserted


def apply_reversals_rest(rows: Iterable[Mapping[str, Any]], *, url: str, key: str) -> int:
    """Upsert compensating credit_events rows via Supabase PostgREST."""
    rows_list = [dict(row) for row in rows]
    if not rows_list:
        return 0
    client = RestClient(url, key)
    client.upsert("credit_events", rows_list, on_conflict="request_id")
    return len(rows_list)


def _print_report(
    candidates: list[ReversibleCreditCandidate],
    summary: list[dict[str, Any]],
    events_path: Path,
) -> None:
    print(f"Audit log verified intact (unmodified): {events_path}")
    print(f"Reversible classifier-only/unstable credit events: {len(candidates)}")
    for c in candidates:
        preview = (c.excerpt or "").replace("\n", "\\n")[:60]
        print(
            f"  - {c.request_id} | {c.ts} | ip={c.client_ip} user={c.user or '-'} | "
            f"{c.verdict} delta={c.delta} | t1={c.tier1} | {c.classification} ({c.stability_detail}) | excerpt={preview!r}"
        )
    print("\nAffected users:")
    if not summary:
        print("  (none)")
        return
    for row in summary:
        print(
            f"  - ip={row['client_ip']} user={row['user'] or '-'} | "
            f"events={row['reversible_events']} (unstable={row['unstable_events']}) | "
            f"cumulative={row['before_total']} (last_session={row.get('last_session_total', row['before_total'])}) "
            f"refund=-{row['refund_delta']} after={row['after_total']}"
        )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="List and reverse wrongful bad-credit events.")
    parser.add_argument("--events", default=str(DEFAULT_EVENTS_PATH), help="Chained audit log path")
    parser.add_argument("--short-cutoff", type=int, default=12, help="Short-prompt token cutoff")
    parser.add_argument(
        "--unstable-only",
        action="store_true",
        help="Only reverse classifier-only events that are also short or perturbation-unstable",
    )
    parser.add_argument(
        "--no-classifier",
        action="store_true",
        help="Skip ONNX perturbation stability check (classify strictly by audit signals)",
    )
    parser.add_argument(
        "--out-jsonl",
        default=None,
        help="Optional standalone JSONL path to write compensating credit_events rows",
    )
    parser.add_argument(
        "--apply-db",
        action="store_true",
        help="Write compensating credit_events rows to Postgres (SUPABASE_DB_URL / --db-url)",
    )
    parser.add_argument("--db-url", default=None, help="Postgres connection string override")
    parser.add_argument(
        "--apply-rest",
        action="store_true",
        help="Write compensating credit_events rows to Supabase PostgREST",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    load_env()
    args = parse_args(argv)
    events_path = Path(args.events)
    records = load_audit_records(events_path)

    tier2: Tier2Recheck | None = None
    if not args.no_classifier:
        clf = DebertaOnnxClassifier()
        if clf.is_onnx_loaded:
            tier2 = Tier2Recheck(classifier=clf)

    candidates, ip_totals = find_reversible_credit_events(
        records,
        tier2=tier2,
        short_cutoff=args.short_cutoff,
        unstable_only=args.unstable_only,
    )
    summary = summarize_affected_users(candidates, ip_totals)
    _print_report(candidates, summary, events_path)

    comp_rows = build_compensating_credit_events(candidates, ip_totals)
    if args.out_jsonl:
        written = write_reversals_jsonl(comp_rows, args.out_jsonl)
        print(f"\nWrote {written} new compensating credit_events row(s) to {args.out_jsonl}")

    if args.apply_db:
        dsn = args.db_url or os.getenv("SUPABASE_DB_URL")
        if not dsn:
            print("SUPABASE_DB_URL (or --db-url) required for --apply-db", file=sys.stderr)
            return 2
        inserted = apply_reversals_sql(comp_rows, dsn)
        print(f"\nInserted {inserted} compensating credit_events row(s) into Postgres")

    if args.apply_rest:
        url = os.getenv("SUPABASE_URL")
        key = os.getenv("SUPABASE_SERVICE_KEY")
        if not url or not key:
            print("SUPABASE_URL and SUPABASE_SERVICE_KEY required for --apply-rest", file=sys.stderr)
            return 2
        upserted = apply_reversals_rest(comp_rows, url=url, key=key)
        print(f"\nUpserted {upserted} compensating credit_events row(s) via PostgREST")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
