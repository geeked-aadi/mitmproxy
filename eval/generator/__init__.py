"""Synthetic poisoned and benign file corpus generator for evaluation."""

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

__all__ = [
    "DEFAULT_INJECTION_PAYLOADS",
    "generate_benign_code_samples",
    "generate_benign_file_samples",
    "generate_corpus",
    "generate_poisoned_code_samples",
    "generate_poisoned_docx_samples",
    "generate_poisoned_notebook_samples",
    "generate_poisoned_pdf_samples",
    "write_corpus",
]
