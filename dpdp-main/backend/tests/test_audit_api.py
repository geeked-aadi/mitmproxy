"""API integration tests for SQLite audit persistence and /api/audit endpoints (Milestone 7)."""

import logging
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

from audit.audit_service import AuditService
from llm.exceptions import LLMServiceUnavailableError
from llm.llm_service import LLMService
import main
from main import app
from tests.conftest import authenticate_test_client


def _make_mock_provider(provider_name: str, model_name: str, side_effect=None, reply: str = "Hi <PERSON_1>."):
    mock_client = MagicMock()
    mock_client.provider_name = provider_name
    mock_client.model_name = model_name
    mock_client.is_configured = True
    if side_effect is not None:
        mock_client.generate_content = MagicMock(side_effect=side_effect)
    else:
        mock_client.generate_content = MagicMock(return_value=reply)
    return mock_client


def test_audit_api_persists_success_and_failures_without_pii(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "api_audit.db"
    monkeypatch.setenv("AUDIT_DB_PATH", str(db_file))
    monkeypatch.delenv("AUDIT_API_KEY", raising=False)

    with TestClient(app) as client:
        authenticate_test_client(client, role="ADMIN")
        # 1. Successful Gemini request -> restored locally, only sanitized prompt in audit DB
        ok_provider = _make_mock_provider("gemini", "gemini-3.6-flash", reply="Hello <PERSON_1>, PAN <PAN_1>.")
        monkeypatch.setattr(main, "_llm_service", LLMService(client=ok_provider, audit_store=main._audit_service))

        res_ok = client.post(
            "/api/generate",
            json={"text": "My name is Rahul Sharma. My PAN is ABCDE1234F."},
        )
        assert res_ok.status_code == 200
        req_id_ok = res_ok.json()["request_id"]

        # 2. Failed Ollama request -> persisted with llm_status="failed"
        fail_provider = _make_mock_provider(
            "ollama",
            "qwen2.5:1.5b",
            side_effect=LLMServiceUnavailableError("Ollama down"),
        )
        monkeypatch.setattr(main, "_llm_service", LLMService(client=fail_provider, audit_store=main._audit_service))

        res_fail = client.post(
            "/api/generate",
            json={"text": "My name is Priya Nair."},
        )
        assert res_fail.status_code == 503

        # 3. Query GET /api/audit and GET /api/audit/{request_id}
        list_resp = client.get("/api/audit?limit=10&offset=0")
        assert list_resp.status_code == 200
        list_data = list_resp.json()
        assert list_data["total_records"] >= 2

        rec_resp = client.get(f"/api/audit/{req_id_ok}")
        assert rec_resp.status_code == 200
        rec_data = rec_resp.json()
        assert rec_data["provider"] == "gemini"
        assert rec_data["sanitized_prompt"] == "My name is <PERSON_1>. My PAN is <PAN_1>."
        assert rec_data["llm_status"] == "completed"
        assert rec_data["reinsertion_status"] == "completed"
        assert rec_data["restored_entity_count"] == 2
        assert rec_data["processing_latency_ms"] > 0

        # Ensure raw PII and restored_response never appear in audit API
        assert "Rahul Sharma" not in list_resp.text
        assert "ABCDE1234F" not in list_resp.text
        assert "Priya Nair" not in list_resp.text
        assert "restored_response" not in list_resp.text

        # 4. Missing request_id -> HTTP 404
        assert client.get("/api/audit/missing-req-id-999").status_code == 404


def test_audit_api_key_authentication_and_no_key_logging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    db_file = tmp_path / "auth_audit.db"
    monkeypatch.setenv("AUDIT_DB_PATH", str(db_file))
    secret_audit_key = "super-secret-audit-key-test"
    monkeypatch.setenv("AUDIT_API_KEY", secret_audit_key)

    with TestClient(app) as client:
        with caplog.at_level(logging.DEBUG, logger="privacy_gateway"):
            assert client.get("/api/audit").status_code == 401
            assert client.get("/api/audit", headers={"X-Audit-Key": secret_audit_key}).status_code == 401
            assert (
                client.get("/api/audit", headers={"Authorization": "Bearer invalid.token"}).status_code
                == 401
            )
            headers = authenticate_test_client(client, role="ADMIN")
            ok = client.get("/api/audit", headers=headers)
            assert ok.status_code == 200

    assert secret_audit_key not in caplog.text
    assert "invalid.token" not in caplog.text
    assert headers["Authorization"].split(" ")[1] not in caplog.text
