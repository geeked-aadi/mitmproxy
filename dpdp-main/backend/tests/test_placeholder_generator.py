"""Unit tests for PlaceholderGenerator (Milestone 3)."""

from tokenization.placeholder_generator import PlaceholderGenerator


def test_typed_placeholders_and_independent_counters() -> None:
    gen = PlaceholderGenerator()

    assert gen.get_or_create_placeholder("PERSON", "Rahul Sharma") == "<PERSON_1>"
    assert gen.get_or_create_placeholder("PAN", "ABCDE1234F") == "<PAN_1>"
    assert gen.get_or_create_placeholder("AADHAAR", "1234-5678-9012") == "<AADHAAR_1>"
    assert gen.get_or_create_placeholder("GSTIN", "29ABCDE1234F1Z5") == "<GSTIN_1>"
    assert gen.get_or_create_placeholder("VOTER_ID", "ABC1234567") == "<VOTER_ID_1>"
    assert gen.get_or_create_placeholder("PASSPORT", "N1234567") == "<PASSPORT_1>"
    assert gen.get_or_create_placeholder("ADDRESS", "12 MG Road, Bengaluru") == "<ADDRESS_1>"
    assert gen.get_or_create_placeholder("LOCATION", "Bengaluru") == "<LOCATION_1>"
    assert gen.get_or_create_placeholder("EMAIL", "rahul@example.com") == "<EMAIL_1>"
    assert gen.get_or_create_placeholder("PHONE", "+91 9876543210") == "<PHONE_1>"

    assert gen.get_or_create_placeholder("PERSON", "Priya Nair") == "<PERSON_2>"
    assert gen.get_or_create_placeholder("PAN", "ZZZZZ9999A") == "<PAN_2>"


def test_repeated_value_consistency_and_normalization() -> None:
    gen = PlaceholderGenerator()

    p1 = gen.get_or_create_placeholder("PERSON", "Rahul Sharma")
    p2 = gen.get_or_create_placeholder("PERSON", "Rahul  Sharma")
    p3 = gen.get_or_create_placeholder("EMAIL", "Rahul.Test@Example.com")
    p4 = gen.get_or_create_placeholder("EMAIL", "rahul.test@example.com")

    assert p1 == p2 == "<PERSON_1>"
    assert p3 == p4 == "<EMAIL_1>"
    # Original value preserved in mapping
    assert gen.get_mapping()["<PERSON_1>"] == "Rahul Sharma"
    assert gen.get_mapping()["<EMAIL_1>"] == "Rahul.Test@Example.com"


def test_separate_requests_get_separate_mappings() -> None:
    req1 = PlaceholderGenerator()
    req2 = PlaceholderGenerator()

    assert req1.get_or_create_placeholder("PERSON", "Rahul Sharma") == "<PERSON_1>"
    assert req2.get_or_create_placeholder("PERSON", "Priya Nair") == "<PERSON_1>"
    assert req1.get_mapping() != req2.get_mapping()
