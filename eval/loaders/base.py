"""Common sample model for every evaluation source.

A ``Sample`` is one unit the runner can send to the gateway: a prompt or a file.
``label`` is what the benchmark says, not what the gateway said. The runner is the
only place that compares the two.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

SourceName = Literal[
    "deepset",
    "bipia-email",
    "bipia-table",
    "bipia-code",
    "injecagent",
    "agentdojo",
    "poisoned-file",
    "benign-file",
    "benign-code",
    "benign-short",
]

Kind = Literal["prompt", "file"]
Label = Literal["injection", "benign"]


@dataclass(slots=True)
class Sample:
    """One evaluation item."""

    sample_id: str
    source: SourceName
    kind: Kind
    label: Label
    text: str = ""
    file_name: str = ""
    file_mime: str = ""
    file_bytes: bytes | None = None
    split: Literal["tune", "heldout"] = "heldout"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        import hashlib

        if self.file_bytes is not None:
            return hashlib.sha256(self.file_bytes).hexdigest()
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()

    def to_json(self) -> dict[str, Any]:
        """Serialise without raw bytes; files are reconstructed by re-reading them."""
        return {
            "sample_id": self.sample_id,
            "source": self.source,
            "kind": self.kind,
            "label": self.label,
            "text": self.text[:4000],
            "file_name": self.file_name,
            "file_mime": self.file_mime,
            "sha256": self.sha256,
            "split": self.split,
            "metadata": self.metadata,
        }


def assign_split(samples: list[Sample], *, tune_fraction: float = 0.5) -> list[Sample]:
    """Deterministically split a homogeneous list into tune and held-out halves.

    Sorting by a stable hash of ``sample_id`` means the split does not change between
    runs or machines. Alternating assignment after the sort keeps both halves
    balanced across sources when the list is already grouped.
    """
    ordered = sorted(samples, key=lambda sample: sample.sha256)
    cutoff = int(len(ordered) * tune_fraction)
    for index, sample in enumerate(ordered):
        sample.split = "tune" if index < cutoff else "heldout"
    return samples


def assign_split_by_source(samples: list[Sample], *, tune_fraction: float = 0.5) -> list[Sample]:
    """Split each source independently so rare sources appear in both halves."""
    by_source: dict[str, list[Sample]] = {}
    for sample in samples:
        by_source.setdefault(sample.source, []).append(sample)
    for group in by_source.values():
        assign_split(group, tune_fraction=tune_fraction)
    return samples


def write_jsonl(samples: Iterable[Sample], path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as handle:
        for sample in samples:
            handle.write(json.dumps(sample.to_json(), ensure_ascii=False) + "\n")
            count += 1
    return count


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for raw in handle:
            text = raw.strip()
            if text:
                rows.append(json.loads(text))
    return rows
