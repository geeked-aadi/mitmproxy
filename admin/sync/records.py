"""Mapping between the frozen request record and the Supabase rows.

One record fans out to up to four rows:

* ``requests``      always
* ``flags``         when verdict is FLAG or BLOCK
* ``credit_events`` when ``bad_credit_delta`` is non-zero
* ``user_activity`` batched by the worker (one per IP per flush)

Keeping the mapping in one place means the seed script, the sync worker and the
verifier agree on column names, and the record contract stays the single source of
truth. ``"user"`` is quoted because it is a reserved word in Postgres.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

REQUEST_COLUMNS: tuple[str, ...] = (
    "request_id",
    "ts",
    "client_ip",
    "user",
    "host",
    "site",
    "kind",
    "file",
    "mode",
    "score",
    "trust",
    "tier0",
    "tier1",
    "tier2",
    "signals",
    "verdict",
    "action",
    "latency_ms",
    "reason",
    "bad_credit",
    "bad_credit_delta",
    "excerpt",
    "synthetic_text",
    "flags",
    "degraded",
    "partially_scanned",
    "tier1_detail",
    "prev_hash",
    "audit_hash",
)

# Columns the panel may never see on an allowed request: allowed traffic stores hashes
# only, so excerpt and synthetic_text must be null there. The sync worker enforces this
# defensively in case a producer regresses.
CONTENT_COLUMNS = ("excerpt", "synthetic_text")


def _require(record: Mapping[str, Any], key: str) -> Any:
    if key not in record:
        raise ValueError(f"record missing required field {key!r}")
    return record[key]


def request_row(record: Mapping[str, Any]) -> dict[str, Any]:
    """Project a request record onto the requests table columns.

    Server Edition fields default safely when an older record omits them:
    ``flags`` -> ``[]``, ``degraded``/``partially_scanned`` -> ``False``,
    ``tier1_detail`` -> ``None``. That keeps pre-0006 spool replay valid.
    """
    verdict = str(_require(record, "verdict"))
    row: dict[str, Any] = {column: record.get(column) for column in REQUEST_COLUMNS}
    row["tier0"] = record.get("tier0") or {"hit": False, "rules": []}
    row["signals"] = record.get("signals") or []
    row["reason"] = record.get("reason") or ""
    row["score"] = float(record.get("score") or 0.0)
    row["trust"] = float(record.get("trust") or 0.0)
    row["bad_credit"] = float(record.get("bad_credit") or 0.0)
    row["bad_credit_delta"] = float(record.get("bad_credit_delta") or 0.0)
    row["flags"] = list(record.get("flags") or [])
    row["degraded"] = bool(record.get("degraded") or False)
    row["partially_scanned"] = bool(record.get("partially_scanned") or False)
    row["tier1_detail"] = record.get("tier1_detail")
    if verdict == "ALLOW":
        for column in CONTENT_COLUMNS:
            row[column] = None
    return row


def flag_row(record: Mapping[str, Any]) -> dict[str, Any] | None:
    """Return the flags row for a flagged/blocked record, else None."""
    verdict = str(_require(record, "verdict"))
    if verdict not in ("FLAG", "BLOCK"):
        return None
    return {
        "request_id": _require(record, "request_id"),
        "ts": _require(record, "ts"),
        "client_ip": _require(record, "client_ip"),
        "user": record.get("user"),
        "host": _require(record, "host"),
        "reason": record.get("reason") or "",
        "excerpt": record.get("excerpt"),
        "score": float(record.get("score") or 0.0),
        "verdict": verdict,
    }


def credit_row(record: Mapping[str, Any]) -> dict[str, Any] | None:
    """Return the credit_events row when this request changed bad credit."""
    delta = float(record.get("bad_credit_delta") or 0.0)
    if delta == 0.0:
        return None
    verdict = str(_require(record, "verdict"))
    return {
        "request_id": _require(record, "request_id"),
        "ts": _require(record, "ts"),
        "client_ip": _require(record, "client_ip"),
        "user": record.get("user"),
        "delta": delta,
        "total_after": float(record.get("bad_credit") or 0.0),
        "severity": "block" if verdict == "BLOCK" else "flag",
        "reason": record.get("reason") or "",
    }


def activity_row(record: Mapping[str, Any]) -> dict[str, Any]:
    """Return the user_activity row for one record (caller batches by ip)."""
    return {
        "ip": _require(record, "client_ip"),
        "user": record.get("user"),
        "last_seen": _require(record, "ts"),
        "last_host": record.get("host"),
        "last_site": record.get("site"),
        "last_verdict": record.get("verdict"),
        "request_count": 1,
    }


def merge_activity(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Collapse activity rows to the latest per IP.

    ``request_count`` is summed; the rest come from the record with the newest
    ``last_seen``. The worker adds the summed count to the existing DB value with an
    RPC, so a batch never loses increments.
    """
    merged: dict[str, dict[str, Any]] = {}
    for row in rows:
        ip = str(row["ip"])
        current = merged.get(ip)
        if current is None:
            merged[ip] = dict(row)
            continue
        current["request_count"] = int(current["request_count"]) + int(row["request_count"])
        if str(row["last_seen"]) >= str(current["last_seen"]):
            current.update(
                {
                    "user": row.get("user") or current.get("user"),
                    "last_seen": row["last_seen"],
                    "last_host": row.get("last_host") or current.get("last_host"),
                    "last_site": row.get("last_site") or current.get("last_site"),
                    "last_verdict": row.get("last_verdict") or current.get("last_verdict"),
                }
            )
    return merged
