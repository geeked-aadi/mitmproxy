"""Tests for Milestone 11: Intelligent Privacy Processing, LLM Segregation, and Trust Scoring."""

import io
import json
from unittest.mock import MagicMock, patch
import uuid
import pytest
from fastapi.testclient import TestClient

from auth.auth_service import AuthService
from auth.jwt_handler import JWTHandler
from config import settings
from main import app
from schemas.analysis_schema import (
    BusinessInformation,
    RiskIndicator,
    StructuredDocumentAnalysis,
)
from documents.processing_service import DocumentProcessingService


@pytest.fixture(scope="module")
def test_client():
    """Create a module-scoped FastAPI TestClient with initialized lifespan."""
    with TestClient(app) as client:
        yield client


@pytest.fixture(scope="module")
def auth_tokens(test_client):
    """Generate dynamic authentication tokens for two separate enterprises and an admin."""
    jwt_handler = JWTHandler()

    ent_a_id = f"ent-a-{uuid.uuid4().hex[:8]}"
    ent_b_id = f"ent-b-{uuid.uuid4().hex[:8]}"
    admin_id = f"admin-{uuid.uuid4().hex[:8]}"

    auth_svc: AuthService = app.state.auth_service
    # Provision users in auth.db
    user_a = auth_svc.register_enterprise(f"{ent_a_id}@corp.com", "Password@123")
    auth_svc.set_account_status(user_a.user_id, "APPROVED")
    user_b = auth_svc.register_enterprise(f"{ent_b_id}@corp.com", "Password@123")
    auth_svc.set_account_status(user_b.user_id, "APPROVED")
    user_admin = auth_svc.provision_admin(f"{admin_id}@minearena.internal", "AdminPass@123")

    ent_a_id = user_a.user_id
    ent_b_id = user_b.user_id
    admin_id = user_admin.user_id

    # Grant active enterprise permissions to ent_a_id and ent_b_id for LOAN_PROCESSING and GENERAL
    access_svc = app.state.access_service
    for eid in [ent_a_id, ent_b_id]:
        for purpose in ["LOAN_PROCESSING", "GENERAL"]:
            req = access_svc.create_access_request(
                enterprise_id=eid,
                purpose=purpose,
                requested_entities=["PERSON", "PAN", "AADHAAR", "LOAN_AMOUNT", "ANNUAL_INCOME", "EMAIL", "PHONE"],
                requested_actions={
                    "PERSON": "TOKENIZE",
                    "PAN": "TOKENIZE",
                    "AADHAAR": "MASK",
                    "LOAN_AMOUNT": "ALLOW",
                    "ANNUAL_INCOME": "ALLOW",
                    "EMAIL": "MASK",
                    "PHONE": "MASK",
                },
                justification=f"Automated evaluation for {purpose}.",
            )
            access_svc.approve_request(
                request_id=req.request_id,
                admin_user_id=admin_id,
                approved_actions={
                    "PERSON": "TOKENIZE",
                    "PAN": "TOKENIZE",
                    "AADHAAR": "MASK",
                    "LOAN_AMOUNT": "ALLOW",
                    "ANNUAL_INCOME": "ALLOW",
                    "EMAIL": "MASK",
                    "PHONE": "MASK",
                },
            )

    token_a = jwt_handler.create_access_token(user_a.user_id, email=user_a.email, role="ENTERPRISE")
    token_b = jwt_handler.create_access_token(user_b.user_id, email=user_b.email, role="ENTERPRISE")
    token_admin = jwt_handler.create_access_token(user_admin.user_id, email=user_admin.email, role="ADMIN")

    return {
        "ent_a": {"id": ent_a_id, "token": token_a, "headers": {"Authorization": f"Bearer {token_a}"}},
        "ent_b": {"id": ent_b_id, "token": token_b, "headers": {"Authorization": f"Bearer {token_b}"}},
        "admin": {"id": admin_id, "token": token_admin, "headers": {"Authorization": f"Bearer {token_admin}"}},
    }


def test_customer_loan_example_sanitized_prompt_and_segregation(test_client, auth_tokens):
    """Test the exact customer loan example specified in Milestone 11 requirements."""
    headers = auth_tokens["ent_a"]["headers"]

    raw_doc_text = (
        "Customer Name: Rahul Sharma\n"
        "PAN: ABCDE1234F\n"
        "Aadhaar: 123456789012\n"
        "Loan Amount: ₹500000\n"
        "Annual Income: ₹80000\n"
    )

    # 1. Upload document (encrypts full text and stores in documents.db)
    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("loan_applicant.txt", raw_doc_text.encode("utf-8"), "text/plain")},
        data={"purpose": "LOAN_PROCESSING"},
        headers=headers,
    )
    assert upload_res.status_code == 201
    doc_id = upload_res.json()["document_id"]

    # 2. Mock LLM output that strictly adheres to the segregation schema
    mock_llm_json = {
        "analysis_summary": "Underwriting evaluation for applicant <PERSON_1>.",
        "business_information": {
            "applicant_reference": "<PERSON_1>",
            "loan_amount_requested": 500000.0,
            "annual_income_stated": 80000.0,
            "debt_to_income_ratio": 6.25,
            "additional_extracted_attributes": {},
        },
        "financial_observations": [
            "Requested principal is 6.25x annual stated income."
        ],
        "risk_indicators": [
            {
                "severity": "HIGH",
                "category": "CREDIT_BURDEN",
                "description": "Debt burden exceeds 4.0x standard unsecured guideline."
            }
        ],
        "recommendations": [
            "Require guarantor documentation before sanction."
        ],
        "processing_status": "COMPLETED"
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        proc_res = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert proc_res.status_code == 200
    data = proc_res.json()
    assert data["status"] == "COMPLETED"
    assert data["applied_actions"]["PERSON"] == "TOKENIZE"
    assert data["applied_actions"]["PAN"] == "TOKENIZE"
    assert data["applied_actions"]["AADHAAR"] == "MASK"
    assert data["applied_actions"]["LOAN_AMOUNT"] == "ALLOW"
    assert data["applied_actions"]["ANNUAL_INCOME"] == "ALLOW"

    # Verify prompt received by mock LLM has tokens, masks, and permitted cleartext
    call_args = mock_provider.generate_content.call_args[0][0]
    assert "<PERSON_1>" in call_args
    assert "<PAN_1>" in call_args
    assert "[MASKED_AADHAAR]" in call_args
    assert "500000" in call_args
    assert "80000" in call_args
    assert "Rahul Sharma" not in call_args
    assert "ABCDE1234F" not in call_args
    assert "123456789012" not in call_args

    # Verify trust score calculation
    trust = data["trust_score"]
    assert trust["overall_score"] > 80.0
    assert trust["breakdown"]["detection_confidence"] is not None
    assert trust["breakdown"]["policy_compliance"] == 100.0
    assert trust["breakdown"]["leakage_validation"] == 100.0


def test_zero_detected_entities_sets_detection_confidence_na(test_client, auth_tokens):
    """Verify that when zero entities are detected, detection confidence is N/A and not inflated."""
    headers = auth_tokens["ent_a"]["headers"]
    plain_text = "Artificial intelligence is transforming healthcare and education."

    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("zero_entities.txt", plain_text.encode("utf-8"), "text/plain")},
        data={"purpose": "GENERAL"},
        headers=headers,
    )
    doc_id = upload_res.json()["document_id"]

    mock_llm_json = {
        "analysis_summary": "General semantic analysis of non-PII text.",
        "business_information": {
            "applicant_reference": "<ANONYMIZED_APPLICANT>",
            "loan_amount_requested": None,
            "annual_income_stated": None,
            "debt_to_income_ratio": None,
            "additional_extracted_attributes": {},
        },
        "financial_observations": [],
        "risk_indicators": [],
        "recommendations": ["No sensitive attributes present."],
        "processing_status": "COMPLETED"
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        proc_res = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "GENERAL", "provider": "gemini"},
            headers=headers,
        )

    assert proc_res.status_code == 200
    data = proc_res.json()
    trust = data["trust_score"]
    # Detection confidence MUST be None (rendered as N/A in UI)
    assert trust["breakdown"]["detection_confidence"] is None
    assert trust["overall_score"] == 100.0  # Compliance, sanitization, leakage, schema all 100%


def test_legacy_document_rejection_without_encrypted_text(test_client, auth_tokens):
    """Verify that legacy documents lacking encrypted_full_text return 422 requiring re-upload."""
    headers = auth_tokens["ent_a"]["headers"]

    # Insert a simulated legacy M10 document with encrypted_full_text = NULL
    legacy_doc_id = str(uuid.uuid4())
    doc_svc = app.state.document_service
    with doc_svc._get_connection() as conn:
        conn.execute(
            """
            INSERT INTO documents (
                document_id, enterprise_id, original_filename, file_format,
                file_size_bytes, purpose, status, total_pages, total_characters,
                total_entities_detected, policy_decision, blocked_entity_types,
                extraction_json, entities_json, error_message, created_at,
                encrypted_full_text
            ) VALUES (?, ?, 'legacy.txt', 'TXT', 100, 'GENERAL', 'PROCESSED', 1, 100, 0, 'ALLOW', '[]', '{}', '[]', NULL, '2026-11-01T00:00:00Z', NULL);
            """,
            (legacy_doc_id, auth_tokens["ent_a"]["id"]),
        )

    # Attempt to process legacy document
    res = test_client.post(
        f"/api/documents/{legacy_doc_id}/process",
        json={"purpose": "GENERAL", "provider": "gemini"},
        headers=headers,
    )
    assert res.status_code == 422
    assert "re-upload" in res.json()["detail"].lower()


def test_outbound_leakage_prevention_fails_closed(test_client, auth_tokens):
    """Verify that outbound leakage detection aborts before the external LLM call and stores no PII."""
    headers = auth_tokens["ent_a"]["headers"]

    text = "Customer Name: Rahul Sharma\nPAN: ABCDE1234F"
    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("leak_test.txt", text.encode("utf-8"), "text/plain")},
        data={"purpose": "LOAN_PROCESSING"},
        headers=headers,
    )
    doc_id = upload_res.json()["document_id"]

    mock_provider = MagicMock()

    # Simulate tokenization leakage defect by patching tokenizer to leave raw value
    with patch.object(
        DocumentProcessingService,
        "_validate_outbound_leakage",
        side_effect=ValueError("Outbound leakage validation detected unmasked sensitive entity."),
    ):
        with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
            res = test_client.post(
                f"/api/documents/{doc_id}/process",
                json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
                headers=headers,
            )

    assert res.status_code == 422
    # Verify mock provider was NEVER called
    mock_provider.generate_content.assert_not_called()

    # Verify failure record in database has status FAILED_SECURITY_VALIDATION and no raw PII
    doc_svc = app.state.document_service
    with doc_svc._get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM document_analyses WHERE document_id = ?;", (doc_id,)
        ).fetchone()
        assert row is not None
        assert row["status"] == "FAILED_SECURITY_VALIDATION"
        assert row["trust_score"] == 0.0
        assert row["analysis_json"] == "{}"
        assert "Rahul Sharma" not in row["sanitized_prompt"]


def test_inbound_leakage_response_concealment(test_client, auth_tokens):
    """Verify that if LLM echoes vaulted original PII, response is concealed and marked FAILED_SECURITY_VALIDATION."""
    headers = auth_tokens["ent_a"]["headers"]

    text = "Customer Name: Rahul Sharma\nPAN: ABCDE1234F"
    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("inbound_leak.txt", text.encode("utf-8"), "text/plain")},
        data={"purpose": "LOAN_PROCESSING"},
        headers=headers,
    )
    doc_id = upload_res.json()["document_id"]

    # LLM echoes the original vaulted name "Rahul Sharma"
    leaking_llm_output = json.dumps({
        "analysis_summary": "Underwriting evaluation for applicant Rahul Sharma.",
        "business_information": {"applicant_reference": "Rahul Sharma"},
        "financial_observations": [],
        "risk_indicators": [],
        "recommendations": [],
        "processing_status": "COMPLETED"
    })

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = leaking_llm_output

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        res = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert res.status_code == 422
    assert "suppressed" in res.json()["detail"].lower()

    # Verify database record does not expose the leaking output
    doc_svc = app.state.document_service
    with doc_svc._get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM document_analyses WHERE document_id = ?;", (doc_id,)
        ).fetchone()
        assert row["status"] == "FAILED_SECURITY_VALIDATION"
        assert row["analysis_json"] == "{}"
        assert "Rahul Sharma" not in row["analysis_json"]


def test_token_restoration_lifecycle_within_ttl_and_masked_irreversibility(test_client, auth_tokens):
    """Verify local token restoration succeeds within TTL and permanently refuses to restore masked values."""
    headers = auth_tokens["ent_a"]["headers"]

    raw_doc_text = "Customer Name: Rahul Sharma\nAadhaar: 123456789012"
    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("restore_test.txt", raw_doc_text.encode("utf-8"), "text/plain")},
        data={"purpose": "LOAN_PROCESSING"},
        headers=headers,
    )
    doc_id = upload_res.json()["document_id"]

    mock_llm_json = {
        "analysis_summary": "Analysis for applicant <PERSON_1> with identity [MASKED_AADHAAR].",
        "business_information": {"applicant_reference": "<PERSON_1>"},
        "financial_observations": ["Observation for <PERSON_1>."],
        "risk_indicators": [],
        "recommendations": [],
        "processing_status": "COMPLETED"
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        proc_res = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )
    assert proc_res.status_code == 200
    analysis_id = proc_res.json()["analysis_id"]

    # 1. Execute authorized local restoration
    restore_res = test_client.post(
        f"/api/documents/{doc_id}/restore-tokens",
        json={"analysis_id": analysis_id},
        headers=headers,
    )
    assert restore_res.status_code == 200
    restore_data = restore_res.json()
    assert restore_data["restored_count"] >= 1
    assert "Rahul Sharma" in restore_data["restored_summary"]
    # Masked value MUST remain masked
    assert "[MASKED_AADHAAR]" in restore_data["restored_summary"]
    assert "123456789012" not in restore_data["restored_summary"]

    # 2. Cross-tenant access attempt by Enterprise B should return 404
    cross_res = test_client.post(
        f"/api/documents/{doc_id}/restore-tokens",
        json={"analysis_id": analysis_id},
        headers=auth_tokens["ent_b"]["headers"],
    )
    assert cross_res.status_code == 404


def test_token_restoration_expired_returns_410(test_client, auth_tokens):
    """Verify that expired vault records return HTTP 410 Gone."""
    headers = auth_tokens["ent_a"]["headers"]

    raw_doc_text = "Customer Name: Rahul Sharma"
    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("exp_test.txt", raw_doc_text.encode("utf-8"), "text/plain")},
        data={"purpose": "LOAN_PROCESSING"},
        headers=headers,
    )
    doc_id = upload_res.json()["document_id"]

    mock_llm_json = {
        "analysis_summary": "Analysis for <PERSON_1>.",
        "business_information": {"applicant_reference": "<PERSON_1>"},
        "financial_observations": [],
        "risk_indicators": [],
        "recommendations": [],
        "processing_status": "COMPLETED"
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        proc_res = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )
    analysis_id = proc_res.json()["analysis_id"]

    # Purge vault mapping to simulate TTL expiration
    app.state.processing_service.mapping_manager._vault._records.clear()

    restore_res = test_client.post(
        f"/api/documents/{doc_id}/restore-tokens",
        json={"analysis_id": analysis_id},
        headers=headers,
    )
    assert restore_res.status_code == 410
    assert "expired" in restore_res.json()["detail"].lower()


def test_tenant_isolation_on_analysis_and_review(test_client, auth_tokens):
    """Verify that Enterprise B cannot access Enterprise A's document analysis or submit review."""
    headers_a = auth_tokens["ent_a"]["headers"]
    headers_b = auth_tokens["ent_b"]["headers"]

    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("tenant_iso.txt", b"Plain test text.", "text/plain")},
        data={"purpose": "GENERAL"},
        headers=headers_a,
    )
    doc_id = upload_res.json()["document_id"]

    mock_llm_json = {
        "analysis_summary": "General summary.",
        "business_information": {},
        "financial_observations": [],
        "risk_indicators": [],
        "recommendations": [],
        "processing_status": "COMPLETED"
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        proc_res = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "GENERAL", "provider": "gemini"},
            headers=headers_a,
        )
    assert proc_res.status_code == 200

    # Enterprise B calls GET /analysis -> 404
    get_res = test_client.get(f"/api/documents/{doc_id}/analysis", headers=headers_b)
    assert get_res.status_code == 404

    # Enterprise B calls POST /review -> 404
    review_res = test_client.post(
        f"/api/documents/{doc_id}/review",
        json={"review_status": "APPROVED", "reviewer_notes": "Cross tenant attempt"},
        headers=headers_b,
    )
    assert review_res.status_code == 404

    # Enterprise A calls POST /review -> 200
    valid_review = test_client.post(
        f"/api/documents/{doc_id}/review",
        json={"review_status": "APPROVED", "reviewer_notes": "Confirmed by Ent A"},
        headers=headers_a,
    )
    assert valid_review.status_code == 200
    assert valid_review.json()["review_status"] == "APPROVED"


def test_idempotent_database_migration_repeated_runs(test_client):
    """Verify that DocumentService _init_db runs idempotently across repeated restarts."""
    doc_svc = app.state.document_service
    # Run _init_db multiple times
    for _ in range(3):
        doc_svc._init_db()

    with doc_svc._get_connection() as conn:
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(documents);").fetchall()}
        assert "encrypted_full_text" in cols

        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
        assert "document_analyses" in tables
