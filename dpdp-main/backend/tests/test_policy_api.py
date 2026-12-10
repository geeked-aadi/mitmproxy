"""API integration tests for Privacy Policy Engine and SQLite policy audit logs (Milestone 8)."""

from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

from llm.llm_service import LLMService
import main
from main import app
from tests.conftest import authenticate_test_client


def test_get_policies_endpoint() -> None:
    with TestClient(app) as client:
        resp = client.get("/api/policies")
    assert resp.status_code == 200
    data = resp.json()
    assert data["success"] is True
    assert data["policy_version"] == "2026.11.1"
    assert data["default_action"] == "BLOCK"
    assert "LOAN_PROCESSING" in data["purposes"]
    assert "GEMINI_API_KEY" not in resp.text


@pytest.mark.parametrize("provider_name,model_name", [("gemini", "gemini-3.6-flash"), ("ollama", "qwen2.5:1.5b")])
def test_policy_block_prevents_gemini_and_ollama_and_creates_safe_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    provider_name: str,
    model_name: str,
) -> None:
    db_file = tmp_path / f"policy_block_{provider_name}.db"
    monkeypatch.setenv("AUDIT_DB_PATH", str(db_file))
    monkeypatch.delenv("AUDIT_API_KEY", raising=False)

    mock_client = MagicMock()
    mock_client.provider_name = provider_name
    mock_client.model_name = model_name
    mock_client.is_configured = True
    mock_client.generate_content = MagicMock(return_value="Should never be called")

    with TestClient(app) as client:
        authenticate_test_client(client, role="ADMIN")
        monkeypatch.setattr(
            main,
            "_llm_service",
            LLMService(client=mock_client, audit_store=main._audit_service),
        )
        # CUSTOMER_SUPPORT blocks AADHAAR and PAN
        resp = client.post(
            "/api/generate",
            json={
                "text": "My Aadhaar is 1234-5678-9012 and PAN is ABCDE1234F.",
                "purpose": "CUSTOMER_SUPPORT",
            },
        )
        assert resp.status_code == 403
        mock_client.generate_content.assert_not_called()
        assert "1234-5678-9012" not in resp.text
        assert "ABCDE1234F" not in resp.text

        audit_resp = client.get("/api/audit?limit=5&offset=0")
        assert audit_resp.status_code == 200
        records = audit_resp.json()["records"]
        assert len(records) == 1
        rec = records[0]
        assert rec["sanitized_prompt"] == "[BLOCKED_BY_POLICY]"
        assert rec["llm_status"] == "blocked"
        assert rec["privacy_status"] == "blocked_by_policy"
        assert rec["policy_decision"] == "BLOCK"
        assert rec["policy_purpose"] == "CUSTOMER_SUPPORT"
        assert rec["policy_actions"] == {"AADHAAR": "BLOCK", "PAN": "BLOCK"}
        assert "1234-5678-9012" not in audit_resp.text
        assert "ABCDE1234F" not in audit_resp.text


def test_loan_processing_mixed_mask_and_tokenize_and_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "policy_mixed.db"
    monkeypatch.setenv("AUDIT_DB_PATH", str(db_file))
    monkeypatch.delenv("AUDIT_API_KEY", raising=False)

    mock_client = MagicMock()
    mock_client.provider_name = "ollama"
    mock_client.model_name = "qwen2.5:1.5b"
    mock_client.is_configured = True
    mock_client.generate_content = MagicMock(
        return_value="Loan check for <PERSON_1>, PAN <PAN_1>, Aadhaar [MASKED_AADHAAR]."
    )

    with TestClient(app) as client:
        authenticate_test_client(client, role="ADMIN")
        monkeypatch.setattr(
            main,
            "_llm_service",
            LLMService(client=mock_client, audit_store=main._audit_service),
        )
        resp = client.post(
            "/api/generate",
            json={
                "text": "My name is Rahul Sharma. Aadhaar 1234-5678-9012 and PAN ABCDE1234F.",
                "purpose": "LOAN_PROCESSING",
            },
        )
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["policy_purpose"] == "LOAN_PROCESSING"
        assert payload["policy_decision"] == "MIXED"
        assert payload["policy_actions"] == {
            "PERSON": "TOKENIZE",
            "AADHAAR": "MASK",
            "PAN": "TOKENIZE",
        }
        assert payload["sanitized_prompt"] == (
            "My name is <PERSON_1>. Aadhaar [MASKED_AADHAAR] and PAN <PAN_1>."
        )
        # Masked Aadhaar must NEVER be restored; tokenized PAN and PERSON are restored
        assert payload["restored_response"] == (
            "Loan check for Rahul Sharma, PAN ABCDE1234F, Aadhaar [MASKED_AADHAAR]."
        )
        assert "1234-5678-9012" not in payload["restored_response"]

        audit_rec = client.get(f"/api/audit/{payload['request_id']}").json()
        assert audit_rec["policy_decision"] == "MIXED"
        assert audit_rec["policy_actions"] == {
            "PERSON": "TOKENIZE",
            "AADHAAR": "MASK",
            "PAN": "TOKENIZE",
        }


def test_invalid_purpose_returns_422() -> None:
    with TestClient(app) as client:
        authenticate_test_client(client, role="ADMIN")
        resp = client.post(
            "/api/tokenize",
            json={"text": "My PAN is ABCDE1234F.", "purpose": "INVALID_PURPOSE"},
        )
    assert resp.status_code == 422
