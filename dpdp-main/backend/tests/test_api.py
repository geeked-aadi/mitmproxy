"""Integration tests for FastAPI endpoints, multi-PII detection, and security."""

import logging

from fastapi.testclient import TestClient
import pytest

from main import app
from tests.conftest import authenticate_test_client


@pytest.fixture(scope="module")
def client() -> TestClient:
    with TestClient(app) as test_client:
        authenticate_test_client(test_client, role="ADMIN")
        yield test_client


def test_root_endpoint(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "running"
    assert "Milestone 2" in data["milestone"]


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["fastapi_status"] == "running"
    assert data["presidio_initialized"] is True
    assert data["nlp_engine_status"] == "loaded"
    assert data["recognizer_registration_status"] == "registered"
    assert data["gliner_initialized"] is True
    assert data["gliner_status"] == "active"
    assert data["overall_detection_status"] == "healthy"
    for expected_entity in ("AADHAAR", "PAN", "GSTIN", "VOTER_ID", "PASSPORT", "EMAIL", "PHONE"):
        assert expected_entity in data["registered_entities"]
    assert len(data["registered_indian_recognizers"]) == 5


def test_detect_presidio_and_gliner_combined(client: TestClient) -> None:
    text = (
        "My name is Rahul Sharma. I live in Bengaluru. "
        "My PAN is ABCDE1234F and email is rahul.sharma@example.com."
    )
    response = client.post("/api/detect", json={"text": text})
    assert response.status_code == 200
    payload = response.json()

    assert payload["success"] is True
    assert payload["detection_engines"] == {"presidio": "active", "gliner": "active"}

    detected = {(e["entity_type"], e["value"], e["source"]) for e in payload["entities"]}
    assert ("PERSON", "Rahul Sharma", "GLiNER") in detected
    assert ("PAN", "ABCDE1234F", "Presidio") in detected
    assert ("EMAIL", "rahul.sharma@example.com", "Presidio") in detected
    assert any(e["entity_type"] in ("LOCATION", "ADDRESS") and e["value"] == "Bengaluru" for e in payload["entities"])

    for entity in payload["entities"]:
        assert text[entity["start"] : entity["end"]] == entity["value"] == entity["text"]


def test_detect_multiple_pii_entities(client: TestClient) -> None:
    text = (
        "PAN ABCDE1234F, Aadhaar 1234-5678-9012, GSTIN 29ABCDE1234F1Z5, "
        "Voter ABC1234567, Passport N1234567, Email alice.test@example.com, "
        "Phone +91 9876543210."
    )
    response = client.post("/api/detect", json={"text": text})
    assert response.status_code == 200
    payload = response.json()

    assert payload["success"] is True
    assert payload["total_entities"] == len(payload["entities"])
    detected_types = {e["entity_type"] for e in payload["entities"]}

    assert {"PAN", "AADHAAR", "GSTIN", "VOTER_ID", "PASSPORT", "EMAIL", "PHONE"}.issubset(
        detected_types
    )

    # Verify exact character offsets and non-overlapping spans
    previous_end = 0
    for entity in payload["entities"]:
        assert text[entity["start"] : entity["end"]] == entity["text"]
        assert entity["start"] >= previous_end
        assert 0.0 <= entity["confidence"] <= 1.0
        previous_end = entity["end"]


def test_detect_no_pii_text(client: TestClient) -> None:
    text = "The quarterly engineering review is scheduled for next Tuesday afternoon."
    response = client.post("/api/detect", json={"text": text})
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True
    assert payload["total_entities"] == 0
    assert payload["entities"] == []


def test_detect_no_pii_first_person_pronoun_regression(client: TestClient) -> None:
    text = (
        "Today is a beautiful day. I am working on my college project. "
        "Tomorrow we have a technical presentation."
    )
    response = client.post("/api/detect", json={"text": text})
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True
    assert payload["total_entities"] == 0
    assert payload["entities"] == []


def test_detect_kannada_code_mixed_regression(client: TestClient) -> None:
    text = "Nanna hesaru Rahul Sharma. Naanu Davangere alli iddini."
    response = client.post("/api/detect", json={"text": text})
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True
    assert [(e["entity_type"], e["value"]) for e in payload["entities"]] == [
        ("PERSON", "Rahul Sharma"),
        ("LOCATION", "Davangere"),
    ]


def test_detect_common_nouns_healthcare_education_zero_entities(client: TestClient) -> None:
    text = "Artificial intelligence is transforming healthcare and education."
    response = client.post("/api/detect", json={"text": text})
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True
    assert payload["total_entities"] == 0
    assert payload["entities"] == []


@pytest.mark.parametrize("bad_payload", [{"text": ""}, {"text": "   "}, {}])
def test_detect_empty_or_invalid_input(client: TestClient, bad_payload: dict) -> None:
    response = client.post("/api/detect", json=bad_payload)
    assert response.status_code == 422
    payload = response.json()
    assert payload["success"] is False


def test_no_raw_pii_in_logs(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    secret_pan = "ZXCVB9876Q"
    secret_email = "private.user@example.org"
    text = f"Sensitive PAN is {secret_pan} and email is {secret_email}."

    with caplog.at_level(logging.DEBUG, logger="privacy_gateway"):
        response = client.post("/api/detect", json={"text": text})

    assert response.status_code == 200
    assert secret_pan not in caplog.text
    assert secret_email not in caplog.text
