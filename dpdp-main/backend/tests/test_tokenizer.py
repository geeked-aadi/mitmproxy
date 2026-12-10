"""Unit tests for PIITokenizer and leakage validation (Milestone 3)."""

import pytest

from schemas.detection_schema import DetectedEntity
from tokenization.tokenizer import LeakageValidationError, PIITokenizer


def test_tokenize_single_and_repeated_entity() -> None:
    text = "Rahul Sharma contacted support. Rahul Sharma shared his PAN ABCDE1234F."
    entities = [
        DetectedEntity(entity_type="PERSON", text="Rahul Sharma", start=0, end=12, confidence=0.95, source="GLiNER"),
        DetectedEntity(entity_type="PERSON", text="Rahul Sharma", start=32, end=44, confidence=0.94, source="GLiNER"),
        DetectedEntity(entity_type="PAN", text="ABCDE1234F", start=60, end=70, confidence=0.90, source="Presidio"),
    ]

    result = PIITokenizer().tokenize(text, entities)
    assert result.sanitized_text == "<PERSON_1> contacted support. <PERSON_1> shared his PAN <PAN_1>."
    assert result.total_entities == 3
    assert result.entity_counts == {"PERSON": 2, "PAN": 1}
    assert result.placeholder_to_original == {
        "<PERSON_1>": "Rahul Sharma",
        "<PAN_1>": "ABCDE1234F",
    }
    assert result.leakage_validated is True


def test_tokenize_multiple_entity_types_preserves_surrounding_text() -> None:
    text = "Name: Priya Nair | Email: priya@example.com | Aadhaar: 1234-5678-9012."
    entities = [
        DetectedEntity(entity_type="PERSON", text="Priya Nair", start=6, end=16, confidence=0.95, source="GLiNER"),
        DetectedEntity(entity_type="EMAIL", text="priya@example.com", start=26, end=43, confidence=1.0, source="Presidio"),
        DetectedEntity(entity_type="AADHAAR", text="1234-5678-9012", start=55, end=69, confidence=0.85, source="Presidio"),
    ]

    result = PIITokenizer().tokenize(text, entities)
    assert result.sanitized_text == "Name: <PERSON_1> | Email: <EMAIL_1> | Aadhaar: <AADHAAR_1>."
    assert result.total_entities == 3


def test_tokenize_resolves_overlapping_spans_safely() -> None:
    text = "PAN is ABCDE1234F."
    entities = [
        DetectedEntity(entity_type="PAN", text="ABCDE1234F", start=7, end=17, confidence=0.80, source="Presidio"),
        DetectedEntity(entity_type="LOCATION", text="ABCDE1234F", start=7, end=17, confidence=0.90, source="GLiNER"),
    ]

    result = PIITokenizer().tokenize(text, entities)
    assert result.sanitized_text == "PAN is <PAN_1>."
    assert result.total_entities == 1


def test_tokenize_empty_and_no_pii_text() -> None:
    tokenizer = PIITokenizer()
    with pytest.raises(ValueError):
        tokenizer.tokenize("   ", [])

    clean_text = "Today is a beautiful day."
    result = tokenizer.tokenize(clean_text, [])
    assert result.sanitized_text == clean_text
    assert result.total_entities == 0
    assert result.entity_counts == {}
    assert result.placeholder_to_original == {}


def test_leakage_validation_detects_unreplaced_pii() -> None:
    # Simulate a second missed occurrence of the same PII value
    text = "Rahul Sharma called. Rahul Sharma confirmed."
    entities = [
        DetectedEntity(entity_type="PERSON", text="Rahul Sharma", start=0, end=12, confidence=0.95, source="GLiNER"),
    ]
    with pytest.raises(LeakageValidationError):
        PIITokenizer().tokenize(text, entities)
