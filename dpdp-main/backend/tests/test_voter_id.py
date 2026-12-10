"""Tests for Indian Voter ID (EPIC) detection."""

from detection.presidio_engine import PresidioDetectionEngine
from utils.validators import validate_voter_id_structure


def test_voter_id_positive(engine: PresidioDetectionEngine) -> None:
    text = "Voter ID number is ABC1234567."
    results = engine.detect(text)
    voter_results = [r for r in results if r.entity_type == "VOTER_ID"]

    assert len(voter_results) == 1
    entity = voter_results[0]
    assert entity.text == "ABC1234567"
    assert text[entity.start : entity.end] == "ABC1234567"


def test_voter_id_negative(engine: PresidioDetectionEngine) -> None:
    text = "Invalid EPICs: AB1234567 and ABCD123456 and ABC12345678"
    results = engine.detect(text)
    voter_results = [r for r in results if r.entity_type == "VOTER_ID"]
    assert voter_results == []


def test_voter_id_configurable_pattern() -> None:
    custom_engine = PresidioDetectionEngine(
        voter_id_patterns=[r"(?<![A-Z0-9])[A-Z]{2}/[0-9]{2}/[0-9]{3}/[0-9]{6}(?![A-Z0-9])"]
    )
    text = "Legacy EPIC: MH/01/123/456789"
    results = custom_engine.detect(text)
    assert any(r.entity_type == "VOTER_ID" and r.text == "MH/01/123/456789" for r in results)


def test_voter_id_structural_validation() -> None:
    ok = validate_voter_id_structure("ABC1234567")
    assert ok.format_valid is True
    assert ok.note == "format_match_only"
