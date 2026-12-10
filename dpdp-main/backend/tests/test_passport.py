"""Tests for Indian Passport number detection."""

from detection.presidio_engine import PresidioDetectionEngine
from utils.validators import validate_passport_structure


def test_passport_positive(engine: PresidioDetectionEngine) -> None:
    text = "Passport number N1234567 was submitted."
    results = engine.detect(text)
    passport_results = [r for r in results if r.entity_type == "PASSPORT"]

    assert len(passport_results) == 1
    entity = passport_results[0]
    assert entity.text == "N1234567"
    assert text[entity.start : entity.end] == "N1234567"
    assert entity.validation_note == "format_match_only"


def test_passport_negative(engine: PresidioDetectionEngine) -> None:
    text = "Invalid passports: 12345678, NN123456, N123456, N12345678"
    results = engine.detect(text)
    passport_results = [r for r in results if r.entity_type == "PASSPORT"]
    assert passport_results == []


def test_passport_structural_validation() -> None:
    res = validate_passport_structure("N1234567")
    assert res.format_valid is True
    assert res.note == "format_match_only"
