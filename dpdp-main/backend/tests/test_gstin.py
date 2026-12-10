"""Tests for Indian GSTIN detection and structural validation."""

from detection.presidio_engine import PresidioDetectionEngine
from utils.validators import validate_gstin_structure


def test_gstin_positive(engine: PresidioDetectionEngine) -> None:
    text = "Vendor GSTIN: 29ABCDE1234F1Z5 for billing."
    results = engine.detect(text)
    gstin_results = [r for r in results if r.entity_type == "GSTIN"]

    assert len(gstin_results) == 1
    entity = gstin_results[0]
    assert entity.text == "29ABCDE1234F1Z5"
    assert text[entity.start : entity.end] == "29ABCDE1234F1Z5"
    assert entity.confidence >= 0.85


def test_gstin_negative_invalid_formats(engine: PresidioDetectionEngine) -> None:
    text = "Bad GSTINs: 29ABCDE1234F1A5 and 29ABCDE1234F1Z and 999ABCDE1234F1Z5"
    results = engine.detect(text)
    gstin_results = [r for r in results if r.entity_type == "GSTIN"]
    assert gstin_results == []


def test_gstin_structural_validation() -> None:
    res = validate_gstin_structure("29ABCDE1234F1Z5")
    assert res.format_valid is True
    assert res.structurally_valid is True

    bad = validate_gstin_structure("99ABCDE1234F1A5")
    assert bad.format_valid is False
