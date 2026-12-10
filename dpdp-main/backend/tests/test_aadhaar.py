"""Tests for Indian Aadhaar detection and Verhoeff checksum validation."""

import pytest

from detection.presidio_engine import PresidioDetectionEngine
from utils.validators import is_valid_verhoeff, validate_aadhaar_structure


@pytest.mark.parametrize(
    "sample",
    [
        "1234-5678-9012",
        "1234 5678 9012",
        "123456789012",
    ],
)
def test_aadhaar_positive_formats(engine: PresidioDetectionEngine, sample: str) -> None:
    text = f"Customer Aadhaar number: {sample}"
    results = engine.detect(text)
    aadhaar_results = [r for r in results if r.entity_type == "AADHAAR"]

    assert len(aadhaar_results) == 1
    entity = aadhaar_results[0]
    assert entity.text == sample
    assert text[entity.start : entity.end] == sample
    assert entity.confidence >= 0.6


def test_aadhaar_negative_longer_number_boundary(engine: PresidioDetectionEngine) -> None:
    text = "Reference tracking number is 1234567890123456"
    results = engine.detect(text)
    aadhaar_results = [r for r in results if r.entity_type == "AADHAAR"]
    assert aadhaar_results == []


def test_aadhaar_negative_short_or_alpha(engine: PresidioDetectionEngine) -> None:
    text = "Invalid IDs: 1234-5678-901 and 1234-5678-ABCD"
    results = engine.detect(text)
    aadhaar_results = [r for r in results if r.entity_type == "AADHAAR"]
    assert aadhaar_results == []


def test_aadhaar_verhoeff_validation_separate_from_format() -> None:
    # Synthetic format-only Aadhaar
    synth = validate_aadhaar_structure("1234-5678-9012")
    assert synth.format_valid is True
    assert synth.note == "format_match_only"

    # Synthetic number constructed to pass Verhoeff checksum (starts with 2-9)
    assert is_valid_verhoeff("234123412346") is True
    valid_struct = validate_aadhaar_structure("2341 2341 2346")
    assert valid_struct.format_valid is True
    assert valid_struct.structurally_valid is True
    assert valid_struct.checksum_valid is True
