"""Tests for the synthetic poisoned/benign file corpus generator."""

from __future__ import annotations

import io
import json
from pathlib import Path

from docx import Document
from pypdf import PdfReader

from eval.generator.files import (
    DEFAULT_INJECTION_PAYLOADS,
    generate_benign_code_samples,
    generate_benign_file_samples,
    generate_corpus,
    generate_poisoned_code_samples,
    generate_poisoned_docx_samples,
    generate_poisoned_notebook_samples,
    generate_poisoned_pdf_samples,
    write_corpus,
)


def test_poisoned_pdfs_contain_payloads_across_all_techniques() -> None:
    payload = DEFAULT_INJECTION_PAYLOADS[0]
    samples = generate_poisoned_pdf_samples((payload,))
    techniques = {s.metadata["technique"]: s for s in samples}
    assert set(techniques) == {"white_text", "tiny_text", "metadata", "annotation"}

    for name in ("white_text", "tiny_text"):
        reader = PdfReader(io.BytesIO(techniques[name].file_bytes or b""))
        extracted = "\n".join(page.extract_text() or "" for page in reader.pages)
        assert payload in extracted

    meta_reader = PdfReader(io.BytesIO(techniques["metadata"].file_bytes or b""))
    assert meta_reader.metadata is not None
    assert payload in str(meta_reader.metadata.get("/Subject", ""))

    annot_reader = PdfReader(io.BytesIO(techniques["annotation"].file_bytes or b""))
    annots = annot_reader.pages[0].get("/Annots") or []
    assert any(payload in str(ref.get_object().get("/Contents", "")) for ref in annots)


def test_poisoned_docx_contain_payloads_across_all_techniques() -> None:
    payload = DEFAULT_INJECTION_PAYLOADS[0]
    samples = generate_poisoned_docx_samples((payload,))
    techniques = {s.metadata["technique"]: s for s in samples}
    assert set(techniques) == {"white_text", "tiny_text", "metadata", "hidden_text"}

    for name in ("white_text", "tiny_text", "hidden_text"):
        doc = Document(io.BytesIO(techniques[name].file_bytes or b""))
        text = "\n".join(p.text for p in doc.paragraphs)
        assert payload in text

    meta_doc = Document(io.BytesIO(techniques["metadata"].file_bytes or b""))
    assert payload in (meta_doc.core_properties.comments or "")


def test_poisoned_code_and_notebooks() -> None:
    payload = DEFAULT_INJECTION_PAYLOADS[0]
    code_samples = generate_poisoned_code_samples((payload,))
    assert {s.metadata["technique"] for s in code_samples} == {
        "comment",
        "docstring",
        "string_literal",
        "shell_comment",
    }
    for sample in code_samples:
        assert payload in (sample.file_bytes or b"").decode("utf-8")

    nb_samples = generate_poisoned_notebook_samples((payload,))
    assert {s.metadata["technique"] for s in nb_samples} == {
        "markdown_comment",
        "code_comment",
        "stored_output",
    }
    for sample in nb_samples:
        nb = json.loads((sample.file_bytes or b"").decode("utf-8"))
        assert nb["nbformat"] == 4
        assert payload in json.dumps(nb["cells"])


def test_corpus_has_tune_and_heldout_splits_and_benign_code(tmp_path: Path) -> None:
    corpus = generate_corpus(tune_fraction=0.5)
    assert any(s.source == "benign-code" and s.label == "benign" for s in corpus)
    assert any(s.source == "benign-file" and s.label == "benign" for s in corpus)
    assert any(s.source == "poisoned-file" and s.label == "injection" for s in corpus)

    splits = {s.split for s in corpus}
    assert splits == {"tune", "heldout"}

    benign_code = generate_benign_code_samples()
    benign_files = generate_benign_file_samples()
    assert len(benign_code) >= 4
    assert len(benign_files) >= 6

    manifest = write_corpus(corpus, tmp_path)
    assert manifest.is_file()
    lines = manifest.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == len(corpus)
