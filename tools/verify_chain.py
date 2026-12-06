#!/usr/bin/env python3
"""Verify the local hash chain and compare audit hashes with Supabase.

Two independent checks:

1. **Local chain** — every line of ``data/audit/events.jsonl`` must chain from
   genesis by the definition in ``shared/audit_chain.py`` (proposed in
   ``CONTRACT_CHANGE.md`` §1). Any tampered field, reordered line or broken
   ``prev_hash`` is reported with its line number.
2. **Cloud copy** — for every verified local record that exists in Supabase's
   ``requests`` table, ``requests.audit_hash`` must equal the local value. Rows
   present in one place and not the other are reported as ``missing_remote`` /
   ``missing_local`` so a stalled sync is visible, not hidden.

Exit codes: 0 = chain valid and no cloud mismatch, 1 = problems, 2 = usage error.

Usage:
    python tools/verify_chain.py
    python tools/verify_chain.py --events data/audit/events.jsonl --json

    SUPABASE_URL=... SUPABASE_SERVICE_KEY=... python tools/verify_chain.py
    python tools/verify_chain.py --dsn "postgresql://..."     # local cluster

Without cloud credentials only the local chain is checked; the report says so
explicitly instead of implying the cloud copy was verified.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.audit import ChainManifest, verify_audit_dir  # noqa: E402
from shared.audit_chain import ChainReport, verify_file  # noqa: E402

DEFAULT_EVENTS = REPO_ROOT / "data" / "audit" / "events.jsonl"
DEFAULT_MANIFEST = REPO_ROOT / "data" / "audit" / "chain_manifest.json"


@dataclass(slots=True)
class CloudMismatch:
    request_id: str
    kind: str  # hash_mismatch | missing_remote | missing_local
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"request_id": self.request_id, "kind": self.kind, "detail": self.detail}


@dataclass(slots=True)
class VerificationReport:
    chain: ChainReport
    checked_cloud: bool = False
    remote_rows: int = 0
    compared: int = 0
    mismatches: list[CloudMismatch] = field(default_factory=list)
    cloud_error: str = ""
    events_path: str = ""

    @property
    def ok(self) -> bool:
        return self.chain.ok and not self.mismatches and not self.cloud_error

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "events_path": self.events_path,
            "chain": self.chain.to_dict(),
            "cloud": {
                "checked": self.checked_cloud,
                "remote_rows": self.remote_rows,
                "compared": self.compared,
                "mismatches": [m.to_dict() for m in self.mismatches],
                "error": self.cloud_error,
            },
        }


def load_records(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.exists():
        return records
    with path.open("r", encoding="utf-8") as handle:
        for raw in handle:
            text = raw.strip()
            if not text:
                continue
            try:
                value = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                records.append(value)
    return records


def fetch_remote_hashes_rest(url: str, key: str, request_ids: Iterable[str]) -> dict[str, str]:
    """Fetch ``{request_id: audit_hash}`` for the given ids via PostgREST."""
    from shared.supabase_rest import RestClient

    ids = list(request_ids)
    result: dict[str, str] = {}
    client = RestClient(url, key)
    try:
        for start in range(0, len(ids), 100):
            chunk = ids[start : start + 100]
            in_list = "(" + ",".join(_quote(rid) for rid in chunk) + ")"
            rows = client.select(
                "requests",
                columns="request_id,audit_hash",
                params={"request_id": f"in.{in_list}"},
            )
            for row in rows:
                result[str(row["request_id"])] = str(row.get("audit_hash") or "")
    finally:
        client.close()
    return result


def fetch_remote_hashes_sql(dsn: str, request_ids: Iterable[str]) -> dict[str, str]:
    """Same, through a direct Postgres connection."""
    try:
        import psycopg  # type: ignore[import-not-found]

        connection = psycopg.connect(dsn)
    except ModuleNotFoundError:
        import psycopg2  # type: ignore[import-not-found]

        connection = psycopg2.connect(dsn)
    ids = list(request_ids)
    result: dict[str, str] = {}
    try:
        with connection.cursor() as cursor:
            for start in range(0, len(ids), 100):
                chunk = ids[start : start + 100]
                cursor.execute(
                    "select request_id, audit_hash from public.requests where request_id = any(%s)",
                    (chunk,),
                )
                for request_id, audit_hash in cursor.fetchall():
                    result[str(request_id)] = str(audit_hash or "")
    finally:
        connection.close()
    return result


def _quote(value: str) -> str:
    """PostgREST in.(...) list element quoting."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def compare_hashes(
    local: Mapping[str, str],
    remote: Mapping[str, str],
    *,
    limit_report: int = 100,
) -> tuple[int, list[CloudMismatch]]:
    """Compare local and remote hash maps; return (compared, mismatches)."""
    mismatches: list[CloudMismatch] = []
    compared = 0
    for request_id, local_hash in local.items():
        remote_hash = remote.get(request_id)
        if remote_hash is None:
            mismatches.append(
                CloudMismatch(request_id, "missing_remote", "record is local but not in Supabase")
            )
            continue
        compared += 1
        if remote_hash != local_hash:
            mismatches.append(
                CloudMismatch(
                    request_id,
                    "hash_mismatch",
                    f"local {local_hash[:12]}… != remote {remote_hash[:12]}…",
                )
            )
    for request_id in remote:
        if request_id not in local:
            mismatches.append(
                CloudMismatch(request_id, "missing_local", "row is in Supabase but not in the local chain")
            )
    if len(mismatches) > limit_report:
        trimmed = mismatches[:limit_report]
        trimmed.append(
            CloudMismatch(
                "-",
                "truncated",
                f"{len(mismatches) - limit_report} more mismatches not shown",
            )
        )
        return compared, trimmed
    return compared, mismatches


def verify(
    events_path: Path = DEFAULT_EVENTS,
    *,
    manifest_path: Path | None = None,
    supabase_url: str = "",
    service_key: str = "",
    dsn: str = "",
) -> VerificationReport:
    effective_manifest = manifest_path or (events_path.parent / "chain_manifest.json")
    if effective_manifest.is_file():
        chain = verify_audit_dir(events_path, effective_manifest)
        manifest = ChainManifest.load(effective_manifest)
        records: list[dict[str, Any]] = []
        seen: set[str] = set()
        for seg in manifest.segments:
            if seg.name in seen:
                continue
            seen.add(seg.name)
            records.extend(load_records(events_path.parent / seg.name))
        records.extend(load_records(events_path))
    else:
        chain = verify_file(events_path)
        records = load_records(events_path)

    report = VerificationReport(chain=chain, events_path=str(events_path))

    local_hashes = {
        str(record["request_id"]): str(record.get("audit_hash") or "")
        for record in records
        if record.get("request_id") and record.get("audit_hash")
    }

    if not local_hashes:
        return report

    try:
        if supabase_url and service_key:
            remote = fetch_remote_hashes_rest(supabase_url, service_key, local_hashes.keys())
        elif dsn:
            remote = fetch_remote_hashes_sql(dsn, local_hashes.keys())
        else:
            return report
    except Exception as exc:  # noqa: BLE001 - cloud is optional, report it
        report.cloud_error = str(exc)
        return report

    report.checked_cloud = True
    report.remote_rows = len(remote)
    compared, mismatches = compare_hashes(local_hashes, remote)
    report.compared = compared
    report.mismatches = mismatches
    return report


def render_text(report: VerificationReport) -> str:
    lines: list[str] = []
    chain = report.chain
    status = "OK" if chain.ok else "FAILED"
    lines.append(f"local chain: {status} ({chain.verified}/{chain.total} records)")
    if chain.first_hash:
        lines.append(f"  first hash: {chain.first_hash}")
        lines.append(f"  last  hash: {chain.last_hash}")
    for issue in chain.issues[:20]:
        lines.append(f"  line {issue.line}: {issue.kind}: {issue.detail}")
    if len(chain.issues) > 20:
        lines.append(f"  … {len(chain.issues) - 20} more issues")
    duplicates = chain.duplicate_request_ids
    if duplicates:
        lines.append(f"  duplicate request_ids: {len(duplicates)} (first: {duplicates[0]})")

    if report.cloud_error:
        lines.append(f"cloud copy: ERROR ({report.cloud_error})")
    elif not report.checked_cloud:
        lines.append("cloud copy: not checked (no SUPABASE_URL/SERVICE_KEY or --dsn)")
    else:
        lines.append(
            f"cloud copy: compared {report.compared} of {report.remote_rows} remote rows; "
            f"{len(report.mismatches)} mismatches"
        )
        for mismatch in report.mismatches[:20]:
            lines.append(f"  {mismatch.request_id}: {mismatch.kind}: {mismatch.detail}")
        if len(report.mismatches) > 20:
            lines.append(f"  … {len(report.mismatches) - 20} more mismatches")
    lines.append("RESULT: " + ("PASS" if report.ok else "FAIL"))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    from gateway.config import read_secret_value
    from shared.env import load_env

    load_env()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, default=DEFAULT_EVENTS)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--url", default=os.environ.get("SUPABASE_URL", ""))
    parser.add_argument(
        "--key",
        default=read_secret_value("SUPABASE_SERVICE_KEY") or read_secret_value("SUPABASE_KEY"),
    )
    parser.add_argument("--dsn", default=os.environ.get("SUPABASE_DB_URL", ""))
    parser.add_argument("--json", action="store_true", help="emit the full report as JSON")
    parser.add_argument("--strict-cloud", action="store_true", help="fail when the cloud was not checked")
    args = parser.parse_args(argv)

    if not args.events.exists() and not args.events.is_absolute():
        args.events = REPO_ROOT / args.events
    if args.manifest is not None and not args.manifest.exists() and not args.manifest.is_absolute():
        args.manifest = REPO_ROOT / args.manifest
    report = verify(
        args.events,
        manifest_path=args.manifest,
        supabase_url=args.url,
        service_key=args.key,
        dsn=args.dsn,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_text(report))

    if not report.ok:
        return 1
    if args.strict_cloud and not report.checked_cloud:
        print("error: --strict-cloud requires SUPABASE_URL/--key or --dsn", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
