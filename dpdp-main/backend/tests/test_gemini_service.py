"""Unit tests for GeminiClient, LLMService, and OutboundAuditStore (Milestone 4)."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from google.genai import errors as genai_errors
import pytest

from llm.exceptions import (
    LLMConfigurationError,
    LLMEmptyResponseError,
    LLMModelUnavailableError,
    LLMNetworkError,
    LLMRateLimitError,
    LLMServiceUnavailableError,
    LLMTimeoutError,
)
from llm.gemini_client import GeminiClient
from llm.llm_service import LLMService, OutboundAuditStore


def _make_client_with_mock_sdk(mock_generate, max_retries: int = 0) -> GeminiClient:
    client = GeminiClient(
        api_key="AIzaSyFakeTestKeyForUnitTestsOnly",
        model_name="gemini-3.6-flash",
        max_retries=max_retries,
    )
    client._client = SimpleNamespace(models=SimpleNamespace(generate_content=mock_generate))
    return client


def test_gemini_service_successful_generation_and_audit_capture() -> None:
    mock_generate = MagicMock(
        return_value=SimpleNamespace(text="Loan eligibility depends on income and credit history.")
    )
    client = _make_client_with_mock_sdk(mock_generate)
    audit_store = OutboundAuditStore()
    service = LLMService(client=client, audit_store=audit_store)

    sanitized_prompt = "My name is <PERSON_1>. My PAN is <PAN_1>. Help me understand loan eligibility."
    response_text, record = service.generate(request_id="req-123", sanitized_prompt=sanitized_prompt)

    mock_generate.assert_called_once_with(
        model="gemini-3.6-flash",
        contents=sanitized_prompt,
    )
    assert "Loan eligibility" in response_text
    assert record.request_id == "req-123"
    assert record.model == "gemini-3.6-flash"
    assert record.sanitized_prompt == sanitized_prompt
    assert record.tokenization_status == "completed"
    assert record.llm_status == "completed"
    assert audit_store.get("req-123") == record


def test_gemini_missing_api_key_raises_configuration_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    client = GeminiClient(api_key="", model_name="gemini-3.8-flash")
    with pytest.raises(LLMConfigurationError):
        client.generate_content("Hello <PERSON_1>")


def test_gemini_empty_response_raises() -> None:
    mock_generate = MagicMock(return_value=SimpleNamespace(text="   "))
    client = _make_client_with_mock_sdk(mock_generate)
    with pytest.raises(LLMEmptyResponseError):
        client.generate_content("Hello <PERSON_1>")


def test_gemini_rate_limit_timeout_network_and_model_errors() -> None:
    # Timeout
    client_timeout = _make_client_with_mock_sdk(MagicMock(side_effect=TimeoutError("timed out")))
    with pytest.raises(LLMTimeoutError):
        client_timeout.generate_content("Hello")

    # Network failure
    client_net = _make_client_with_mock_sdk(MagicMock(side_effect=OSError("connection reset")))
    with pytest.raises(LLMNetworkError):
        client_net.generate_content("Hello")

    # APIError subclasses / status codes
    err_429 = genai_errors.APIError(429, {"error": {"message": "Rate limit exceeded"}}, None)
    client_429 = _make_client_with_mock_sdk(MagicMock(side_effect=err_429))
    with pytest.raises(LLMRateLimitError):
        client_429.generate_content("Hello")

    err_404 = genai_errors.APIError(404, {"error": {"message": "Model not found"}}, None)
    client_404 = _make_client_with_mock_sdk(MagicMock(side_effect=err_404))
    with pytest.raises(LLMModelUnavailableError):
        client_404.generate_content("Hello")

    err_401 = genai_errors.APIError(401, {"error": {"message": "Invalid key AIzaSyFakeTestKeyForUnitTestsOnly"}}, None)
    client_401 = _make_client_with_mock_sdk(MagicMock(side_effect=err_401))
    with pytest.raises(LLMConfigurationError) as exc_info:
        client_401.generate_content("Hello")
    assert "AIzaSyFakeTestKeyForUnitTestsOnly" not in str(exc_info.value)


def test_gemini_503_server_error_classified_as_service_unavailable() -> None:
    err_503 = genai_errors.ServerError(
        503,
        {"error": {"code": 503, "message": "This model is currently experiencing high demand.", "status": "UNAVAILABLE"}},
        None,
    )
    client_503 = _make_client_with_mock_sdk(MagicMock(side_effect=err_503))
    with pytest.raises(LLMServiceUnavailableError) as exc_info:
        client_503.generate_content("Hello <PERSON_1>")
    assert "temporarily unavailable due to high demand" in str(exc_info.value)
    assert "AIzaSyFakeTestKeyForUnitTestsOnly" not in str(exc_info.value)
