"""Request contract and Swagger/OpenAPI JSON validation tests for all three endpoints."""

from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

from llm.llm_service import LLMService, OutboundAuditStore
import main
from main import app
from tests.conftest import authenticate_test_client


@pytest.fixture(scope="module")
def client() -> TestClient:
    with TestClient(app) as test_client:
        authenticate_test_client(test_client, role="ADMIN")
        yield test_client


@pytest.fixture
def mocked_gemini(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    mock_client = MagicMock()
    mock_client.model_name = "gemini-3.6-flash"
    mock_client.is_configured = True
    mock_client.generate_content = MagicMock(return_value="Mocked Gemini response.")
    monkeypatch.setattr(
        main,
        "_llm_service",
        LLMService(client=mock_client, audit_store=OutboundAuditStore()),
    )
    return mock_client.generate_content


def test_openapi_request_schemas_have_valid_json_examples(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    for schema_name in ("DetectRequest", "TokenizeRequest", "GenerateRequest"):
        schema = spec["components"]["schemas"][schema_name]
        assert schema["type"] == "object"
        assert "text" in schema["required"]
        assert isinstance(schema["example"]["text"], str)


@pytest.mark.parametrize("endpoint", ["/api/detect", "/api/tokenize", "/api/generate"])
def test_valid_json_request_body_all_endpoints(
    client: TestClient, mocked_gemini: MagicMock, endpoint: str
) -> None:
    response = client.post(
        endpoint,
        json={"text": "Rahul Sharma contacted support. Rahul Sharma shared PAN ABCDE1234F."},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True


@pytest.mark.parametrize("endpoint", ["/api/detect", "/api/tokenize", "/api/generate"])
def test_invalid_raw_json_returns_422_with_hint(client: TestClient, endpoint: str) -> None:
    response = client.post(
        endpoint,
        content="My name is Rahul Sharma",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422
    payload = response.json()
    assert payload["success"] is False
    assert payload["details"][0]["type"] == "json_invalid"
    assert "hint" in payload


@pytest.mark.parametrize("endpoint", ["/api/detect", "/api/tokenize", "/api/generate"])
@pytest.mark.parametrize("bad_json", [{}, {"text": ""}, {"text": "   "}])
def test_missing_or_empty_text_returns_422(
    client: TestClient, endpoint: str, bad_json: dict
) -> None:
    response = client.post(endpoint, json=bad_json)
    assert response.status_code == 422
    assert response.json()["success"] is False


@pytest.mark.parametrize("endpoint", ["/api/detect", "/api/tokenize", "/api/generate"])
def test_no_pii_request_all_endpoints(
    client: TestClient, mocked_gemini: MagicMock, endpoint: str
) -> None:
    text = "Today is a beautiful day. I am working on my college project."
    response = client.post(endpoint, json={"text": text})
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True
    if endpoint == "/api/detect":
        assert payload["total_entities"] == 0
    elif endpoint == "/api/tokenize":
        assert payload["sanitized_text"] == text
        assert payload["total_entities"] == 0
    else:
        assert payload["sanitized_prompt"] == text
