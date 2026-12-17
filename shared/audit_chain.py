git"""SHA-256 hash chain for the local audit log.

The audit log at ``data/audit/events.jsonl`` is the source of truth for every request.
Each line is one JSON object (the request record from the frozen contract) with two
chain fields:

``prev_hash``
    The previous record's ``audit_hash``, or :data:`GENESIS_HASH` for the first record.
``audit_hash``
    ``sha256(prev_hash + "\\n" + canonical_json(record without audit_hash))`` in hex.

``canonical_json`` sorts keys and removes insignificant whitespace, so a record can be
re-serialised by any component and still verify. This definition is proposed in
``CONTRACT_CHANGE.md`` section 1; until Agent B acks it, this module is still the only
definition in the repo and the verifier reports what it finds.

The module has no third-party dependencies and never touches the network.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
HASH_KEY = "audit_hash"
PREV_KEY = "prev_hash"


class ChainError(ValueError):
    """Raised when a record cannot be chained (wrong types, missing hash)."""


def canonical_json(record: Mapping[str, Any]) -> str:
    """Serialise a record deterministically, excluding its own ``audit_hash``.

    Sorting keys makes the hash independent of insertion order; compact separators make
    it independent of pretty-printing. ``ensure_ascii=False`` keeps non-ASCII text
    readable in the payload (and is applied identically on both sides).
    """
    body = {key: value for key, value in record.items() if key != HASH_KEY}
    try:
        return json.dumps(
            body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:  # non-JSON value in a record
        raise ChainError(f"record is not JSON-serialisable: {exc}") from exc


def compute_audit_hash(prev_hash: str, record: Mapping[str, Any]) -> str:
    """Return the audit hash for ``record`` chained after ``prev_hash``."""
    if not isinstance(prev_hash, str) or len(prev_hash) != 64:
        raise ChainError("prev_hash must be a 64-character hex string")
    payload = canonical_json(record)
    digest = hashlib.sha256()
    digest.update(prev_hash.encode("utf-8"))
    digest.update(b"\n")
    digest.update(payload.encode("utf-8"))
    return digest.hexdigest()


def stamp_record(prev_hash: str, record: Mapping[str, Any]) -> dict[str, Any]:
    """Return a copy of ``record`` with ``prev_hash`` and ``audit_hash`` set."""
    stamped = dict(record)
    stamped[PREV_KEY] = prev_hash
    stamped.pop(HASH_KEY, None)
    stamped[HASH_KEY] = compute_audit_hash(prev_hash, stamped)
    return stamped


def verify_record(prev_hash: str, record: Mapping[str, Any]) -> str:
    """Verify one record against ``prev_hash`` and return its audit hash.

    Raises :class:`ChainError` with a human-readable reason when the record is
    malformed or the hash does not match.
    """
    if PREV_KEY not in record:
        raise ChainError("missing prev_hash")
    if record[PREV_KEY] != prev_hash:
        raise ChainError(
            f"prev_hash mismatch: expected {prev_hash[:12]}…, got {str(record[PREV_KEY])[:12]}…"
        )
    stored = record.get(HASH_KEY)
    if not isinstance(stored, str) or len(stored) != 64:
        raise ChainError("missing or malformed audit_hash")
    expected = compute_audit_hash(prev_hash, record)
    if stored != expected:
        raise ChainError(f"audit_hash mismatch: expected {expected[:12]}…, got {stored[:12]}…")
    return stored


@dataclass(slots=True)
class ChainIssue:
    """One problem found while verifying a chain."""

    line: int
    kind: str
    detail: str
    request_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "line": self.line,
            "kind": self.kind,
            "detail": self.detail,
            "request_id": self.request_id,
        }


@dataclass(slots=True)
class ChainReport:
    """Result of verifying a chain of records."""

    total: int = 0
    verified: int = 0
    issues: list[ChainIssue] = field(default_factory=list)
    first_hash: str | None = None
    last_hash: str | None = None
    request_ids: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.issues

    @property
    def duplicate_request_ids(self) -> list[str]:
        seen: set[str] = set()
        dupes: list[str] = []
        for rid in self.request_ids:
            if rid in seen and rid not in dupes:
                dupes.append(rid)
            seen.add(rid)
        return dupes

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "total": self.total,
            "verified": self.verified,
            "first_hash": self.first_hash,
            "last_hash": self.last_hash,
            "issues": [issue.to_dict() for issue in self.issues],
            "duplicate_request_ids": self.duplicate_request_ids,
        }


def _iter_json_lines(lines: Iterable[str]) -> Iterator[tuple[int, str]]:
    for number, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text:
            continue
        yield number, text


def verify_records(records: Iterable[Mapping[str, Any]]) -> ChainReport:
    """Verify an in-memory iterable of records.

    Line numbers start at 1 and count only non-blank records. A chain that does not
    start at :data:`GENESIS_HASH` is reported as ``prev_mismatch`` on the first record.
    """
    report = ChainReport()
    prev = GENESIS_HASH
    for index, record in enumerate(records, start=1):
        report.total += 1
        rid = record.get("request_id") if isinstance(record, Mapping) else None
        if not isinstance(record, Mapping):
            report.issues.append(
                ChainIssue(index, "invalid_record", "record is not a JSON object", None)
            )
            continue
        try:
            digest = verify_record(prev, record)
        except ChainError as exc:
            report.issues.append(ChainIssue(index, "chain_error", str(exc), _rid(rid)))
            prev = str(record.get(HASH_KEY) or prev)
            continue
        report.verified += 1
        report.request_ids.append(str(rid)) if rid is not None else None
        if report.first_hash is None:
            report.first_hash = digest
        report.last_hash = digest
        prev = digest
    return report


def verify_lines(lines: Iterable[str]) -> ChainReport:
    """Verify JSONL text, reporting line numbers for malformed JSON."""
    report = ChainReport()
    prev = GENESIS_HASH
    record_number = 0
    for number, text in _iter_json_lines(lines):
        record_number += 1
        report.total += 1
        try:
            record = json.loads(text)
        except json.JSONDecodeError as exc:
            report.issues.append(
                ChainIssue(number, "invalid_json", f"line {number}: {exc.msg}", None)
            )
            continue
        if not isinstance(record, dict):
            report.issues.append(
                ChainIssue(number, "invalid_record", "record is not a JSON object", None)
            )
            continue
        rid = record.get("request_id")
        try:
            digest = verify_record(prev, record)
        except ChainError as exc:
            report.issues.append(ChainIssue(number, "chain_error", str(exc), _rid(rid)))
            prev = str(record.get(HASH_KEY) or prev)
            continue
        report.verified += 1
        if rid is not None:
            report.request_ids.append(str(rid))
        if report.first_hash is None:
            report.first_hash = digest
        report.last_hash = digest
        prev = digest
    return report


def verify_file(path: str | Path) -> ChainReport:
    """Verify a JSONL audit file. A missing file verifies as an empty chain."""
    audit_path = Path(path)
    if not audit_path.exists():
        return ChainReport()
    with audit_path.open("r", encoding="utf-8") as handle:
        return verify_lines(handle)


def _rid(value: Any) -> str | None:
    return None if value is None else str(value)


class ChainWriter:
    """Append-only writer used by the generator and tests.

    Production writes belong to Agent B's gateway; this class exists so C can produce
    contract-valid fixtures without importing gateway code.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS_HASH
        last = GENESIS_HASH
        with self.path.open("r", encoding="utf-8") as handle:
            for raw in handle:
                text = raw.strip()
                if not text:
                    continue
                try:
                    record = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict) and isinstance(record.get(HASH_KEY), str):
                    last = record[HASH_KEY]
        return last

    @property
    def prev_hash(self) -> str:
        return self._prev

    def append(self, record: Mapping[str, Any]) -> dict[str, Any]:
        stamped = stamp_record(self._prev, record)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(stamped, ensure_ascii=False))
            handle.write("\n")
            handle.flush()
        self._prev = stamped[HASH_KEY]
        return stamped
