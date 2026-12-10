"""Unit and integration tests for BaseLLMProvider, OllamaClient, and provider_factory (Milestone 5)."""

from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import httpx
import pytest

from llm.exceptions import (
    LLMConfigurationError,
    LLMEmptyResponseError,
    LLMModelUnavailableError,
    LLMServiceUnavailableError,
    LLMTimeoutError,
)
from llm.gemini_client import GeminiClient
from llm.llm_service import LLMService, OutboundAuditStore
from llm.ollama_client import OllamaClient
from llm.provider_factory import create_llm_provider
import main
from main import app
from tests.conftest import authenticate_test_client


def test_provider_factory_selection_and_invalid_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    p_gemini = create_llm_provider()
    assert isinstance(p_gemini, GeminiClient)
    assert p_gemini.provider_name == "gemini"

    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    p_ollama = create_llm_provider()
    assert isinstance(p_ollama, OllamaClient)
    assert p_ollama.provider_name == "ollama"

    monkeypatch.setenv("LLM_PROVIDER", "invalid_provider")
    with pytest.raises(LLMConfigurationError):
        create_llm_provider()


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://api.openai.com",
        "http://192.168.1.10:11434",
        "ftp://127.0.0.1:11434",
    ],
)
def test_ollama_rejects_non_loopback_or_invalid_scheme(bad_url: str) -> None:
    with pytest.raises(LLMConfigurationError):
        OllamaClient(base_url=bad_url)


def test_ollama_client_success_and_disables_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_kwargs: dict = {}

    class FakeResponse:
        status_code = 200
        is_redirect = False

        @staticmethod
        def json():
            return {"response": "Local guidance for <PERSON_1>."}

    class FakeHttpxClient:
        def __init__(self, **kwargs):
            captured_kwargs.update(kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, url, json):
            captured_kwargs["url"] = url
            captured_kwargs["json"] = json
            return FakeResponse()

    monkeypatch.setattr("llm.ollama_client.httpx.Client", FakeHttpxClient)
    client = OllamaClient(base_url="http://127.0.0.1:11434", model_name="qwen2.5:1.5b")
    reply = client.generate_content("Hello <PERSON_1>")

    assert reply == "Local guidance for <PERSON_1>."
    assert captured_kwargs["follow_redirects"] is False
    assert captured_kwargs["url"] == "http://127.0.0.1:11434/api/generate"
    assert captured_kwargs["json"]["stream"] is False


@pytest.mark.parametrize(
    ("side_effect", "status_code", "resp_json", "expected_exc"),
    [
        (httpx.ConnectError("refused"), None, None, LLMServiceUnavailableError),
        (httpx.ReadTimeout("timeout"), None, None, LLMTimeoutError),
        (None, 404, {"error": "model not found"}, LLMModelUnavailableError),
        (None, 200, {"response": "   "}, LLMEmptyResponseError),
    ],
)
def test_ollama_error_mappings(
    monkeypatch: pytest.MonkeyPatch,
    side_effect,
    status_code,
    resp_json,
    expected_exc,
) -> None:
    class FakeHttpxClient:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, _url, json):
            if side_effect is not None:
                raise side_effect
            resp = MagicMock()
            resp.is_redirect = False
            resp.status_code = status_code
            resp.json = lambda: resp_json
            return resp

    monkeypatch.setattr("llm.ollama_client.httpx.Client", FakeHttpxClient)
    client = OllamaClient(base_url="http://127.0.0.1:11434", model_name="qwen2.5:1.5b")

    with pytest.raises(expected_exc):
        client.generate_content("Hello <PERSON_1>")


def test_ollama_mode_makes_zero_external_gemini_calls_and_sanitizes_pii(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_gemini(*_args, **_kwargs):
        raise AssertionError("GeminiClient must NOT be instantiated in ollama mode!")

    monkeypatch.setattr("llm.provider_factory.GeminiClient", _forbid_gemini)
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    provider = create_llm_provider()
    assert isinstance(provider, OllamaClient)

    mock_ollama_gen = MagicMock(return_value="Local response for <PERSON_1> regarding <PAN_1>.")
    monkeypatch.setattr(provider, "generate_content", mock_ollama_gen)

    with TestClient(app) as client:
        authenticate_test_client(client, role="ADMIN")
        monkeypatch.setattr(
            main,
            "_llm_service",
            LLMService(client=provider, audit_store=OutboundAuditStore()),
        )
        response = client.post(
            "/api/generate",
            json={"text": "My name is Rahul Sharma. My PAN is ABCDE1234F."},
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["provider"] == "ollama"
    assert payload["model"] == "qwen2.5:1.5b"
    assert payload["sanitized_prompt"] == "My name is <PERSON_1>. My PAN is <PAN_1>."
    mock_ollama_gen.assert_called_once_with("My name is <PERSON_1>. My PAN is <PAN_1>.")
    assert "Rahul Sharma" not in payload["sanitized_prompt"]
    assert "ABCDE1234F" not in payload["sanitized_prompt"]
    assert payload["restored_response"] == "Local response for Rahul Sharma regarding ABCDE1234F."


def test_no_automatic_provider_switching_on_gemini_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    ollama_spy = MagicMock()
    monkeypatch.setattr("llm.provider_factory.OllamaClient", ollama_spy)

    mock_gemini = MagicMock(spec=GeminiClient)
    mock_gemini.provider_name = "gemini"
    mock_gemini.model_name = "gemini-3.6-flash"
    mock_gemini.is_configured = True
    mock_gemini.generate_content = MagicMock(
        side_effect=LLMServiceUnavailableError("Gemini unavailable")
    )

    with TestClient(app) as client:
        authenticate_test_client(client, role="ADMIN")
        monkeypatch.setattr(
            main,
            "_llm_service",
            LLMService(client=mock_gemini, audit_store=OutboundAuditStore()),
        )
        response = client.post(
            "/api/generate",
            json={"text": "My name is Rahul Sharma. My PAN is ABCDE1234F."},
        )

    assert response.status_code == 503
    ollama_spy.assert_not_called()
