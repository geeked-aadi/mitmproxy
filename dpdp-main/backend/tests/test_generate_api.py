"""Integration and outbound privacy tests for POST /api/generate (Milestone 4)."""

from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

from llm.exceptions import (
    LLMProviderError,
    LLMRateLimitError,
    LLMServiceUnavailableError,
    LLMTimeoutError,
)
from llm.llm_service import LLMService, OutboundAuditStore
import main
from main import app
from tests.conftest import authenticate_test_client
from tokenization.tokenizer import LeakageValidationError


@pytest.fixture(scope="module")
def client() -> TestClient:
    with TestClient(app) as test_client:
        authenticate_test_client(test_client, role="ADMIN")
        yield test_client


def _install_mock_gemini(monkeypatch: pytest.MonkeyPatch, reply: str = "Mocked Gemini guidance.") -> tuple[MagicMock, OutboundAuditStore]:
    mock_generate_content = MagicMock(return_value=reply)
    mock_client = MagicMock()
    mock_client.model_name = "gemini-3.8-flash"
    mock_client.is_configured = True
    mock_client.generate_content = mock_generate_content

    audit_store = OutboundAuditStore()
    service = LLMService(client=mock_client, audit_store=audit_store)
    monkeypatch.setattr(main, "_llm_service", service)
    return mock_generate_content, audit_store


def test_generate_sends_only_sanitized_prompt_and_captures_audit(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock_call, audit_store = _install_mock_gemini(
        monkeypatch,
        reply="Loan eligibility depends on income, credit score, and repayment capacity for <PERSON_1>.",
    )

    raw_text = "My name is Rahul Sharma. My PAN is ABCDE1234F. Help me understand loan eligibility."
    response = client.post("/api/generate", json={"text": raw_text})
    assert response.status_code == 200
    payload = response.json()

    expected_sanitized = (
        "My name is <PERSON_1>. My PAN is <PAN_1>. Help me understand loan eligibility."
    )
    assert payload["success"] is True
    assert payload["model"] == "gemini-3.8-flash"
    assert payload["sanitized_prompt"] == expected_sanitized
    assert payload["privacy_status"] == "sanitized"
    assert payload["llm_status"] == "completed"
    assert "<PERSON_1>" in payload["gemini_response"]

    # Inspect EXACT argument passed to Gemini client
    mock_call.assert_called_once_with(expected_sanitized)
    outbound_arg = mock_call.call_args[0][0]
    assert "Rahul Sharma" not in outbound_arg
    assert "ABCDE1234F" not in outbound_arg

    # Inspect response for zero secret/mapping leakage and local restoration
    assert "Rahul Sharma" not in payload["sanitized_prompt"]
    assert "ABCDE1234F" not in payload["sanitized_prompt"]
    assert "Rahul Sharma" not in payload["gemini_response"]
    assert "Rahul Sharma" in payload["restored_response"]
    assert "ciphertext" not in response.text

    # Inspect captured audit record
    record = audit_store.get(payload["request_id"])
    assert record is not None
    assert record.sanitized_prompt == expected_sanitized
    assert record.llm_status == "completed"
    assert record.tokenization_status == "completed"


def test_generate_repeated_person_and_email_sanitized(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock_call, _ = _install_mock_gemini(monkeypatch, reply="Support ticket acknowledged.")
    raw_text = "Rahul Sharma contacted support. Rahul Sharma shared his email rahul.test@gmail.com."
    response = client.post("/api/generate", json={"text": raw_text})
    assert response.status_code == 200

    expected_outbound = "<PERSON_1> contacted support. <PERSON_1> shared his email <EMAIL_1>."
    mock_call.assert_called_once_with(expected_outbound)
    assert "rahul.test@gmail.com" not in mock_call.call_args[0][0]


def test_generate_no_pii_text_passes_unchanged(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock_call, _ = _install_mock_gemini(monkeypatch, reply="Here is a study plan.")
    clean_text = "Today is a beautiful day. I am working on my college project."
    response = client.post("/api/generate", json={"text": clean_text})
    assert response.status_code == 200
    assert response.json()["sanitized_prompt"] == clean_text
    mock_call.assert_called_once_with(clean_text)


def test_generate_tokenization_failure_prevents_gemini_call(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock_call, _ = _install_mock_gemini(monkeypatch)

    def _boom(_text: str):
        raise RuntimeError("Simulated detector failure")

    monkeypatch.setattr(main._presidio_engine, "detect", _boom)
    response = client.post("/api/generate", json={"text": "My PAN is ABCDE1234F."})
    assert response.status_code == 500
    mock_call.assert_not_called()
    assert "ABCDE1234F" not in response.text


def test_generate_leakage_failure_prevents_gemini_call(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock_call, _ = _install_mock_gemini(monkeypatch)

    def _leak_fail(_text: str, _entities):
        raise LeakageValidationError("Simulated leakage detected")

    monkeypatch.setattr(main._pii_tokenizer, "tokenize", _leak_fail)
    response = client.post("/api/generate", json={"text": "My PAN is ABCDE1234F."})
    assert response.status_code == 500
    mock_call.assert_not_called()
    assert "ABCDE1234F" not in response.text


def test_generate_gemini_failure_returns_safe_error_no_fallback(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock_client = MagicMock()
    mock_client.model_name = "gemini-3.8-flash"
    mock_client.is_configured = True
    mock_client.generate_content = MagicMock(side_effect=LLMProviderError("Gemini API server error occurred."))

    service = LLMService(client=mock_client, audit_store=OutboundAuditStore())
    monkeypatch.setattr(main, "_llm_service", service)

    response = client.post("/api/generate", json={"text": "My PAN is ABCDE1234F."})
    assert response.status_code == 502
    assert "ABCDE1234F" not in response.text
    assert "server error" in response.text.lower()


@pytest.mark.parametrize(
    ("exc", "expected_status", "expected_phrase"),
    [
        (
            LLMServiceUnavailableError(
                "Gemini provider is temporarily unavailable due to high demand. Please try again later."
            ),
            503,
            "temporarily unavailable due to high demand",
        ),
        (LLMTimeoutError("Gemini API request timed out."), 504, "timed out"),
        (LLMRateLimitError("Gemini API rate limit or quota exceeded."), 429, "rate limit"),
    ],
)
def test_generate_upstream_status_mapping_and_no_pii_leakage(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    exc: Exception,
    expected_status: int,
    expected_phrase: str,
) -> None:
    mock_client = MagicMock()
    mock_client.model_name = "gemini-3.8-flash"
    mock_client.is_configured = True
    mock_client.generate_content = MagicMock(side_effect=exc)

    service = LLMService(client=mock_client, audit_store=OutboundAuditStore())
    monkeypatch.setattr(main, "_llm_service", service)

    response = client.post("/api/generate", json={"text": "My name is Rahul Sharma. PAN ABCDE1234F."})
    assert response.status_code == expected_status
    assert expected_phrase in response.json()["detail"].lower()
    assert "Rahul Sharma" not in response.text
    assert "ABCDE1234F" not in response.text
