"""Tests for bounded exponential backoff retries in GeminiClient (Milestone 4)."""

import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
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
import main
from main import app
from tests.conftest import authenticate_test_client


def _build_retry_client(mock_generate, max_retries: int = 2) -> GeminiClient:
    client = GeminiClient(
        api_key="AIzaSyFakeTestKeyForUnitTestsOnly",
        model_name="gemini-3.6-flash",
        max_retries=max_retries,
        retry_base_delay_seconds=0.05,
        retry_max_delay_seconds=0.5,
    )
    client._client = SimpleNamespace(models=SimpleNamespace(generate_content=mock_generate))
    return client


def _make_api_error(code: int, message: str = "error", retry_after: str | None = None) -> genai_errors.APIError:
    resp = SimpleNamespace(headers={"Retry-After": retry_after}) if retry_after is not None else None
    if code >= 500:
        return genai_errors.ServerError(code, {"error": {"code": code, "message": message}}, resp)
    return genai_errors.ClientError(code, {"error": {"code": code, "message": message}}, resp)


def test_first_attempt_success_no_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("llm.gemini_client.time.sleep", sleeps.append)

    mock_gen = MagicMock(return_value=SimpleNamespace(text="First attempt OK."))
    client = _build_retry_client(mock_gen, max_retries=2)

    result = client.generate_content("Hello <PERSON_1>")
    assert result == "First attempt OK."
    assert mock_gen.call_count == 1
    assert sleeps == []


def test_503_followed_by_success(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("llm.gemini_client.time.sleep", sleeps.append)

    err_503 = _make_api_error(503, "High demand")
    mock_gen = MagicMock(side_effect=[err_503, SimpleNamespace(text="Recovered on attempt 2.")])
    client = _build_retry_client(mock_gen, max_retries=2)

    result = client.generate_content("Hello <PERSON_1>")
    assert result == "Recovered on attempt 2."
    assert mock_gen.call_count == 2
    assert len(sleeps) == 1


def test_three_consecutive_503_enforces_retry_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("llm.gemini_client.time.sleep", sleeps.append)

    err_503 = _make_api_error(503, "High demand")
    mock_gen = MagicMock(side_effect=[err_503, err_503, err_503, SimpleNamespace(text="Should not reach")])
    client = _build_retry_client(mock_gen, max_retries=2)

    with pytest.raises(LLMServiceUnavailableError):
        client.generate_content("Hello <PERSON_1>")
    assert mock_gen.call_count == 3
    assert len(sleeps) == 2


def test_429_retries_and_respects_bounded_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("llm.gemini_client.time.sleep", sleeps.append)

    err_429 = _make_api_error(429, "Rate limit", retry_after="2.0")
    mock_gen = MagicMock(side_effect=[err_429, err_429, err_429])
    client = _build_retry_client(mock_gen, max_retries=2)

    with pytest.raises(LLMRateLimitError):
        client.generate_content("Hello <PERSON_1>")
    assert mock_gen.call_count == 3
    # Capped at retry_max_delay_seconds=0.5
    assert all(s == 0.5 for s in sleeps)


@pytest.mark.parametrize(
    ("code", "expected_exc"),
    [
        (401, LLMConfigurationError),
        (403, LLMConfigurationError),
        (404, LLMModelUnavailableError),
    ],
)
def test_permanent_client_errors_never_retry(
    monkeypatch: pytest.MonkeyPatch, code: int, expected_exc: type[Exception]
) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("llm.gemini_client.time.sleep", sleeps.append)

    err = _make_api_error(code, "Permanent error")
    mock_gen = MagicMock(side_effect=err)
    client = _build_retry_client(mock_gen, max_retries=2)

    with pytest.raises(expected_exc):
        client.generate_content("Hello <PERSON_1>")
    assert mock_gen.call_count == 1
    assert sleeps == []


def test_empty_response_never_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("llm.gemini_client.time.sleep", sleeps.append)

    mock_gen = MagicMock(return_value=SimpleNamespace(text="   "))
    client = _build_retry_client(mock_gen, max_retries=2)

    with pytest.raises(LLMEmptyResponseError):
        client.generate_content("Hello <PERSON_1>")
    assert mock_gen.call_count == 1
    assert sleeps == []


@pytest.mark.parametrize(
    ("exc", "expected_exc"),
    [
        (TimeoutError("timed out"), LLMTimeoutError),
        (OSError("connection reset"), LLMNetworkError),
    ],
)
def test_timeout_and_network_failures_retry_up_to_limit(
    monkeypatch: pytest.MonkeyPatch, exc: Exception, expected_exc: type[Exception]
) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("llm.gemini_client.time.sleep", sleeps.append)

    mock_gen = MagicMock(side_effect=exc)
    client = _build_retry_client(mock_gen, max_retries=2)

    with pytest.raises(expected_exc):
        client.generate_content("Hello <PERSON_1>")
    assert mock_gen.call_count == 3
    assert len(sleeps) == 2


def test_generate_api_retry_attempts_send_only_sanitized_text_and_safe_logs(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr("llm.gemini_client.time.sleep", lambda _s: None)

    err_503 = _make_api_error(503, "High demand")
    mock_gen = MagicMock(side_effect=[err_503, SimpleNamespace(text="Guidance for <PERSON_1>.")])
    retry_client = _build_retry_client(mock_gen, max_retries=2)

    with TestClient(app) as client:
        authenticate_test_client(client, role="ADMIN")
        monkeypatch.setattr(
            main,
            "_llm_service",
            LLMService(client=retry_client, audit_store=OutboundAuditStore()),
        )
        with caplog.at_level(logging.INFO, logger="privacy_gateway"):
            response = client.post(
                "/api/generate",
                json={"text": "My name is Rahul Sharma. My PAN is ABCDE1234F."},
            )

    assert response.status_code == 200
    assert mock_gen.call_count == 2
    for call in mock_gen.call_args_list:
        outbound = call.kwargs["contents"]
        assert outbound == "My name is <PERSON_1>. My PAN is <PAN_1>."
        assert "Rahul Sharma" not in outbound
        assert "ABCDE1234F" not in outbound

    assert "AIzaSyFakeTestKeyForUnitTestsOnly" not in caplog.text
    assert "Rahul Sharma" not in caplog.text
    assert "ABCDE1234F" not in caplog.text
