"""Lightweight unit tests for EntityMerger (duplicate and overlap resolution)."""

from detection.entity_merger import EntityMerger
from schemas.detection_schema import DetectedEntity


def test_merger_deduplicates_identical_span_keeping_highest_confidence() -> None:
    text = "Contact Rahul Sharma at rahul@example.com."
    merger = EntityMerger()

    e1 = DetectedEntity(
        entity_type="EMAIL",
        text="rahul@example.com",
        start=24,
        end=41,
        confidence=0.85,
        source="Presidio",
    )
    e2 = DetectedEntity(
        entity_type="EMAIL",
        text="rahul@example.com",
        start=24,
        end=41,
        confidence=0.98,
        source="GLiNER",
    )

    merged = merger.merge(text, [e1], [e2])
    assert len(merged) == 1
    assert merged[0].confidence == 0.98
    assert merged[0].value == "rahul@example.com"


def test_merger_prefers_specific_indian_id_over_overlapping_ner() -> None:
    text = "PAN is ABCDE1234F."
    merger = EntityMerger()

    pan = DetectedEntity(
        entity_type="PAN",
        text="ABCDE1234F",
        start=7,
        end=17,
        confidence=0.80,
        source="Presidio",
    )
    false_loc = DetectedEntity(
        entity_type="LOCATION",
        text="ABCDE1234F",
        start=7,
        end=17,
        confidence=0.92,
        source="GLiNER",
    )

    merged = merger.merge(text, [pan], [false_loc])
    assert len(merged) == 1
    assert merged[0].entity_type == "PAN"
    assert merged[0].source == "Presidio"


def test_merger_prefers_address_over_overlapping_location() -> None:
    text = "I live in Vijayanagar, Davangere, Karnataka."
    merger = EntityMerger()

    address = DetectedEntity(
        entity_type="ADDRESS",
        text="Vijayanagar, Davangere, Karnataka",
        start=10,
        end=43,
        confidence=0.72,
        source="GLiNER",
    )
    location = DetectedEntity(
        entity_type="LOCATION",
        text="Davangere",
        start=23,
        end=32,
        confidence=0.88,
        source="GLiNER",
    )

    merged = merger.merge(text, [], [address, location])
    assert len(merged) == 1
    assert merged[0].entity_type == "ADDRESS"
    assert merged[0].value == "Vijayanagar, Davangere, Karnataka"


def test_merger_preserves_distinct_people_and_sorted_offsets() -> None:
    text = "Rahul Sharma met Priya Nair in Bengaluru with PAN ABCDE1234F."
    merger = EntityMerger()

    presidio = [
        DetectedEntity(
            entity_type="PAN",
            text="ABCDE1234F",
            start=50,
            end=60,
            confidence=0.85,
            source="Presidio",
        )
    ]
    gliner = [
        DetectedEntity(
            entity_type="PERSON",
            text="Priya Nair",
            start=17,
            end=27,
            confidence=0.91,
            source="GLiNER",
        ),
        DetectedEntity(
            entity_type="PERSON",
            text="Rahul Sharma",
            start=0,
            end=12,
            confidence=0.94,
            source="GLiNER",
        ),
        DetectedEntity(
            entity_type="LOCATION",
            text="Bengaluru",
            start=31,
            end=40,
            confidence=0.89,
            source="GLiNER",
        ),
    ]

    merged = merger.merge(text, presidio, gliner)
    assert [(e.entity_type, e.value) for e in merged] == [
        ("PERSON", "Rahul Sharma"),
        ("PERSON", "Priya Nair"),
        ("LOCATION", "Bengaluru"),
        ("PAN", "ABCDE1234F"),
    ]
    for e in merged:
        assert text[e.start : e.end] == e.value
