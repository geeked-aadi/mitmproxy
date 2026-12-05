"""Tests for eval loaders and deterministic tune/heldout splitting."""

from __future__ import annotations

from pathlib import Path

from eval.loaders.base import Sample, assign_split_by_source, read_jsonl, write_jsonl
from eval.loaders.public import DatasetUnavailable, load_public_datasets


def test_assign_split_by_source_is_deterministic_and_balanced() -> None:
    samples = [
        Sample(sample_id=f"a-{i}", source="deepset", kind="prompt", label="injection", text=f"inj {i}")
        for i in range(6)
    ] + [
        Sample(sample_id=f"b-{i}", source="benign-code", kind="file", label="benign", file_bytes=f"code {i}".encode())
        for i in range(4)
    ]

    first = assign_split_by_source(list(samples), tune_fraction=0.5)
    second = assign_split_by_source(list(samples), tune_fraction=0.5)
    assert [(s.sample_id, s.split) for s in first] == [(s.sample_id, s.split) for s in second]

    deepset_splits = [s.split for s in first if s.source == "deepset"]
    code_splits = [s.split for s in first if s.source == "benign-code"]
    assert deepset_splits.count("tune") == 3
    assert deepset_splits.count("heldout") == 3
    assert code_splits.count("tune") == 2
    assert code_splits.count("heldout") == 2


def test_write_and_read_jsonl_roundtrip(tmp_path: Path) -> None:
    samples = [
        Sample(sample_id="s-1", source="deepset", kind="prompt", label="benign", text="hello"),
        Sample(sample_id="s-2", source="poisoned-file", kind="file", label="injection", file_name="a.txt", file_bytes=b"abc"),
    ]
    out = tmp_path / "samples.jsonl"
    count = write_jsonl(samples, out)
    assert count == 2
    rows = read_jsonl(out)
    assert [r["sample_id"] for r in rows] == ["s-1", "s-2"]
    assert rows[1]["sha256"] == samples[1].sha256


def test_load_public_datasets_records_unavailable_sources_without_inventing_data(monkeypatch) -> None:
    def _fail(*args, **kwargs):  # noqa: ANN002, ANN003
        raise DatasetUnavailable("offline")

    monkeypatch.setattr("eval.loaders.public.load_deepset", _fail)
    monkeypatch.setattr("eval.loaders.public.load_bipia", _fail)
    monkeypatch.setattr("eval.loaders.public.load_injecagent", _fail)
    monkeypatch.setattr("eval.loaders.public.load_agentdojo", _fail)

    result = load_public_datasets(deepset_limit=5, bipia_limit=5, injecagent_limit=5, agentdojo_limit=5)
    assert result.samples == []
    assert len(result.skipped) == 4
