"""Real local inference tests for GLiNERDetectionEngine (Milestone 2)."""

import pytest

from detection.gliner_engine import GLiNERDetectionEngine


def test_gliner_person_location_and_address_english(gliner_engine: GLiNERDetectionEngine) -> None:
    text = "My name is Rahul Sharma. I live in Vijayanagar, Davangere, Karnataka."
    results = gliner_engine.predict(text)

    persons = [r for r in results if r.entity_type == "PERSON"]
    geo = [r for r in results if r.entity_type in ("LOCATION", "ADDRESS")]

    assert any(p.value == "Rahul Sharma" for p in persons)
    assert any(g.value in ("Vijayanagar", "Davangere", "Karnataka") for g in geo)
    for item in results:
        assert item.source == "GLiNER"
        assert text[item.start : item.end] == item.value
        assert 0.0 < item.confidence <= 1.0


def test_gliner_indian_english_sentences(gliner_engine: GLiNERDetectionEngine) -> None:
    text_city = "My name is Rahul Sharma. I live in Bengaluru."
    res_city = gliner_engine.predict(text_city)
    assert any(r.entity_type == "PERSON" and r.value == "Rahul Sharma" for r in res_city)
    assert any(r.entity_type in ("LOCATION", "ADDRESS") and r.value == "Bengaluru" for r in res_city)

    text_addr = "Customer address is near PB Road, Davangere."
    res_addr = gliner_engine.predict(text_addr)
    assert any(r.value == "PB Road" for r in res_addr)
    assert any(r.value == "Davangere" for r in res_addr)


def test_gliner_kannada_english_code_mixed_evaluation(gliner_engine: GLiNERDetectionEngine) -> None:
    """Evaluate real GLiNER behavior on Kannada-English transliterated text."""
    s1 = "Nanna hesaru Rahul Sharma."
    r1 = gliner_engine.predict(s1)
    assert any(r.entity_type == "PERSON" and r.value == "Rahul Sharma" for r in r1)
    assert not any(r.value.lower() == "nanna hesaru" for r in r1)

    s2 = "Naanu Davangere alli iddini."
    r2 = gliner_engine.predict(s2)
    assert any(r.entity_type == "LOCATION" and r.value == "Davangere" for r in r2)
    assert not any(r.entity_type == "ADDRESS" and r.value == "Davangere" for r in r2)
    assert not any(r.entity_type == "PERSON" for r in r2)

    combined = "Nanna hesaru Rahul Sharma. Naanu Davangere alli iddini."
    r_combined = gliner_engine.predict(combined)
    assert [(r.entity_type, r.value) for r in r_combined] == [
        ("PERSON", "Rahul Sharma"),
        ("LOCATION", "Davangere"),
    ]

    s3 = "Rahul Sharma avaru Vijayanagar alli vasistiddare."
    r3 = gliner_engine.predict(s3)
    assert any(r.entity_type == "PERSON" and r.value == "Rahul Sharma" for r in r3)
    assert any(r.entity_type == "LOCATION" and r.value == "Vijayanagar" for r in r3)


def test_gliner_rejects_first_person_pronoun_in_non_pii_sentence(
    gliner_engine: GLiNERDetectionEngine,
) -> None:
    """Regression test: first-person pronoun 'I' must not be classified as PERSON."""
    text = (
        "Today is a beautiful day. I am working on my college project. "
        "Tomorrow we have a technical presentation."
    )
    results = gliner_engine.predict(text)
    assert results == []


def test_gliner_preserves_genuine_full_address_and_indian_names(
    gliner_engine: GLiNERDetectionEngine,
) -> None:
    """Ensure post-processing does not over-filter genuine Indian names or street addresses."""
    text = "Ananya Rao lives at 12, 3rd Cross, Vijayanagar, Bengaluru 560040."
    results = gliner_engine.predict(text)
    assert any(r.entity_type == "PERSON" and r.value == "Ananya Rao" for r in results)
    assert any(r.entity_type in ("ADDRESS", "LOCATION") for r in results)


def test_gliner_rejects_lowercase_common_nouns_as_location(
    gliner_engine: GLiNERDetectionEngine,
) -> None:
    """Regression test: common nouns like 'healthcare' and 'education' must not be LOCATION."""
    text = "Artificial intelligence is transforming healthcare and education."
    results = gliner_engine.predict(text)
    assert results == []


def test_gliner_preserves_bengaluru_karnataka_and_davangere(
    gliner_engine: GLiNERDetectionEngine,
) -> None:
    """Ensure genuine Indian locations remain detected after common-noun filtering."""
    text = "Offices are located in Bengaluru, Davangere, and across Karnataka."
    results = gliner_engine.predict(text)
    locations = {r.value for r in results if r.entity_type == "LOCATION"}
    assert {"Bengaluru", "Davangere", "Karnataka"}.issubset(locations)


def test_gliner_empty_input_raises(gliner_engine: GLiNERDetectionEngine) -> None:
    with pytest.raises(ValueError):
        gliner_engine.predict("")
    with pytest.raises(ValueError):
        gliner_engine.predict("   ")


def test_gliner_long_text_chunking_preserves_offsets(gliner_engine: GLiNERDetectionEngine) -> None:
    filler = "Enterprise compliance review proceeds according to standard internal policy. " * 22
    tail = "Contact Priya Nair in Mumbai for verification."
    long_text = filler + tail

    assert len(long_text) > 1500
    results = gliner_engine.predict(long_text)

    assert any(r.entity_type == "PERSON" and r.value == "Priya Nair" for r in results)
    assert any(r.entity_type in ("LOCATION", "ADDRESS") and r.value == "Mumbai" for r in results)
    for item in results:
        assert long_text[item.start : item.end] == item.value


def test_gliner_confidence_threshold_filtering(gliner_engine: GLiNERDetectionEngine) -> None:
    text = "My name is Rahul Sharma. I live in Vijayanagar, Davangere, Karnataka."
    original_threshold = gliner_engine.confidence_threshold
    try:
        gliner_engine.confidence_threshold = 0.40
        permissive = gliner_engine.predict(text)

        gliner_engine.confidence_threshold = 0.90
        strict = gliner_engine.predict(text)

        assert len(permissive) >= len(strict)
        assert all(item.confidence >= 0.90 for item in strict)
    finally:
        gliner_engine.confidence_threshold = original_threshold
