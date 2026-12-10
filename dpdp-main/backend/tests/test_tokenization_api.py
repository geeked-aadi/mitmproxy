"""Integration tests for POST /api/tokenize and security guarantees (Milestone 3)."""

import logging

from fastapi.testclient import TestClient
import pytest

import main
from main import app
from tests.conftest import authenticate_test_client


@pytest.fixture(scope="module")
def client() -> TestClient:
    with TestClient(app) as test_client:
        authenticate_test_client(test_client, role="ADMIN")
        yield test_client


def test_tokenize_person_and_pan(client: TestClient) -> None:
    text = "My name is Rahul Sharma. My PAN is ABCDE1234F."
    response = client.post("/api/tokenize", json={"text": text})
    assert response.status_code == 200
    payload = response.json()

    assert payload["success"] is True
    assert payload["request_id"]
    assert payload["sanitized_text"] == "My name is <PERSON_1>. My PAN is <PAN_1>."
    assert payload["total_entities"] == 2
    assert payload["entity_counts"] == {"PERSON": 1, "PAN": 1}
    assert payload["tokenization_status"] == "completed"

    # Must never expose mappings, plaintext PII, ciphertext, or keys
    serialized = response.text
    assert "Rahul Sharma" not in serialized
    assert "ABCDE1234F" not in serialized
    assert "ciphertext" not in serialized


def test_tokenize_repeated_person_and_email(client: TestClient) -> None:
    text = "Rahul Sharma contacted support. Rahul Sharma shared his email rahul.test@gmail.com."
    response = client.post("/api/tokenize", json={"text": text})
    assert response.status_code == 200
    payload = response.json()

    assert payload["sanitized_text"] == (
        "<PERSON_1> contacted support. <PERSON_1> shared his email <EMAIL_1>."
    )
    assert payload["entity_counts"] == {"PERSON": 2, "EMAIL": 1}


def test_tokenize_aadhaar_and_gstin(client: TestClient) -> None:
    text = "My Aadhaar number is 1234-5678-9012 and my GSTIN is 29ABCDE1234F1Z5."
    response = client.post("/api/tokenize", json={"text": text})
    assert response.status_code == 200
    payload = response.json()

    assert payload["sanitized_text"] == (
        "My Aadhaar number is <AADHAAR_1> and my GSTIN is <GSTIN_1>."
    )


def test_tokenize_no_pii_text(client: TestClient) -> None:
    text = "Today is a beautiful day. I am working on my college project."
    response = client.post("/api/tokenize", json={"text": text})
    assert response.status_code == 200
    payload = response.json()

    assert payload["sanitized_text"] == text
    assert payload["total_entities"] == 0
    assert payload["entity_counts"] == {}


def test_tokenize_request_isolation(client: TestClient) -> None:
    text = "My name is Rahul Sharma. My PAN is ABCDE1234F."
    r1 = client.post("/api/tokenize", json={"text": text}).json()
    r2 = client.post("/api/tokenize", json={"text": text}).json()

    assert r1["request_id"] != r2["request_id"]


@pytest.mark.parametrize("bad_payload", [{"text": ""}, {"text": "   "}, {}])
def test_tokenize_invalid_input(client: TestClient, bad_payload: dict) -> None:
    response = client.post("/api/tokenize", json=bad_payload)
    assert response.status_code == 422


def test_tokenize_detection_failure_handling(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _boom(_text: str):
        raise RuntimeError("Simulated detector crash")

    monkeypatch.setattr(main._presidio_engine, "detect", _boom)
    response = client.post("/api/tokenize", json={"text": "My PAN is ABCDE1234F."})
    assert response.status_code == 500
    assert "ABCDE1234F" not in response.text


def test_tokenize_vault_failure_handling(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _vault_boom(*_args, **_kwargs):
        raise RuntimeError("Simulated vault error")

    monkeypatch.setattr(main._mapping_manager, "store_mapping", _vault_boom)
    response = client.post("/api/tokenize", json={"text": "My PAN is ABCDE1234F."})
    assert response.status_code == 500
    assert "ABCDE1234F" not in response.text


def test_tokenize_no_raw_pii_or_key_in_logs(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    secret_pan = "QWERT1234Y"
    with caplog.at_level(logging.DEBUG, logger="privacy_gateway"):
        response = client.post("/api/tokenize", json={"text": f"PAN is {secret_pan}."})
    assert response.status_code == 200
    assert secret_pan not in caplog.text
