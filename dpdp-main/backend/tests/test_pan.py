"""Tests for Indian PAN detection and structural validation."""

from detection.presidio_engine import PresidioDetectionEngine
from utils.validators import validate_pan_structure


def test_pan_positive_standalone(engine: PresidioDetectionEngine) -> None:
    text = "My PAN is ABCDE1234F"
    results = engine.detect(text)
    pan_results = [r for r in results if r.entity_type == "PAN"]

    assert len(pan_results) == 1
    entity = pan_results[0]
    assert entity.text == "ABCDE1234F"
    assert text[entity.start : entity.end] == "ABCDE1234F"
    assert entity.confidence >= 0.8


def test_pan_positive_multiple_occurrences(engine: PresidioDetectionEngine) -> None:
    text = "Primary PAN: ABCPK1234F and secondary PAN: ZZZZZ9999A."
    results = engine.detect(text)
    pan_results = [r for r in results if r.entity_type == "PAN"]

    assert [r.text for r in pan_results] == ["ABCPK1234F", "ZZZZZ9999A"]
    for item in pan_results:
        assert text[item.start : item.end] == item.text


def test_pan_negative_invalid_format(engine: PresidioDetectionEngine) -> None:
    text = "Invalid PAN ABCDE12345 and short ABCD1234F and lower abcde1234f"
    results = engine.detect(text)
    pan_results = [r for r in results if r.entity_type == "PAN"]
    assert pan_results == []


def test_pan_not_matched_inside_gstin(engine: PresidioDetectionEngine) -> None:
    text = "Company GSTIN is 29ABCDE1234F1Z5"
    results = engine.detect(text)
    assert [r.entity_type for r in results] == ["GSTIN"]
    assert results[0].text == "29ABCDE1234F1Z5"


def test_pan_structural_validation() -> None:
    individual = validate_pan_structure("ABCPK1234F")
    assert individual.format_valid is True
    assert individual.structurally_valid is True

    invalid = validate_pan_structure("ABCDE12345")
    assert invalid.format_valid is False
    assert invalid.structurally_valid is False
