"""Comprehensive End-to-End Workflow & Verification Tests.

Covers all 15 required workflow tests:
1. GENERAL purpose analysis without unnecessary approval blocking.
2. LOAN_PROCESSING analysis.
3. Ollama model selection.
4. Ollama connectivity.
5. Successful Ollama analysis.
6. Ollama unavailable.
7. Complete document processing.
8. Page-wise results.
9. Privacy enforcement (global BLOCK & raw PII prevention).
10. Accuracy, precision, and recall calculation against labeled ground-truth.
11. Missing ground-truth dataset handling.
12. Manual review and approval.
13. PDF generation after approval (and blocking prior to approval).
14. PDF privacy validation (zero raw PII).
15. Tenant isolation across enterprise accounts.
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import uuid
import pytest
from fastapi.testclient import TestClient

from auth.auth_service import AuthService
from auth.jwt_handler import JWTHandler
from detection.evaluator import DetectionEvaluator
from llm.exceptions import LLMServiceUnavailableError
from main import app
from schemas.analysis_schema import (
    BusinessInformation,
    RiskIndicator,
    StructuredDocumentAnalysis,
)


@pytest.fixture(scope="module")
def test_client():
    """Create a module-scoped FastAPI TestClient with initialized lifespan."""
    with TestClient(app) as client:
        yield client


@pytest.fixture(scope="module")
def enterprise_tenants(test_client):
    """Provision two distinct enterprise users WITHOUT pre-configured access requests."""
    jwt_handler = JWTHandler()
    auth_svc: AuthService = app.state.auth_service

    uid_a = f"tenant-a-{uuid.uuid4().hex[:8]}"
    uid_b = f"tenant-b-{uuid.uuid4().hex[:8]}"

    user_a = auth_svc.register_enterprise(f"{uid_a}@corp.com", "Password@123")
    auth_svc.set_account_status(user_a.user_id, "APPROVED")

    user_b = auth_svc.register_enterprise(f"{uid_b}@corp.com", "Password@123")
    auth_svc.set_account_status(user_b.user_id, "APPROVED")

    token_a = jwt_handler.create_access_token(user_a.user_id, email=user_a.email, role="ENTERPRISE")
    token_b = jwt_handler.create_access_token(user_b.user_id, email=user_b.email, role="ENTERPRISE")

    return {
        "tenant_a": {
            "id": user_a.user_id,
            "token": token_a,
            "headers": {"Authorization": f"Bearer {token_a}"},
        },
        "tenant_b": {
            "id": user_b.user_id,
            "token": token_b,
            "headers": {"Authorization": f"Bearer {token_b}"},
        },
    }


def _upload_doc(test_client, headers, text: str, purpose: str = "GENERAL") -> str:
    res = test_client.post(
        "/api/documents/upload",
        files={"file": ("sample_loan.txt", text.encode("utf-8"), "text/plain")},
        data={"purpose": purpose},
        headers=headers,
    )
    assert res.status_code == 201, f"Upload failed: {res.text}"
    return res.json()["document_id"]


SAMPLE_DOC_TEXT = (
    "Applicant Name: Vikram Malhotra\n"
    "PAN: ABCDE1234F\n"
    "Aadhaar Number: 123456789012\n"
    "Loan Amount: ₹500000\n"
    "Stated Annual Income: ₹100000\n"
    "Employment: Senior Engineer at DataCorp\n"
)


MOCK_VALID_LLM_JSON = {
    "analysis_summary": "Underwriting evaluation for applicant <PERSON_1>.",
    "executive_summary": "The applicant <PERSON_1> requests ₹500,000 with a debt-to-income multiple of 5.0.",
    "business_information": {
        "applicant_reference": "<PERSON_1>",
        "loan_amount_requested": 500000.0,
        "annual_income_stated": 100000.0,
        "debt_to_income_ratio": 5.0,
        "employment_details": "Senior Engineer at DataCorp",
        "relevant_financial_info": "Documented earnings of 100000.0",
        "additional_extracted_attributes": {},
    },
    "financial_observations": [
        "Principal requested is 5.0x stated annual salary."
    ],
    "key_findings": [
        "Leverage exceeds standard unsecured guideline."
    ],
    "risk_indicators": [
        {
            "severity": "HIGH",
            "category": "CREDIT_BURDEN",
            "description": "Debt burden exceeds acceptable underwriting thresholds."
        }
    ],
    "recommendations": [
        "Request co-signer or additional collateral."
    ],
    "processing_status": "COMPLETED"
}


# ==============================================================================
# 1. GENERAL Purpose Analysis Without Prior Manual Approval
# ==============================================================================
def test_01_general_purpose_analysis_without_prior_approval(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    doc_id = _upload_doc(test_client, headers, SAMPLE_DOC_TEXT, purpose="GENERAL")

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "GENERAL", "provider": "gemini"},
            headers=headers,
        )

    # Crucial assertion: Must not fail with PURPOSE_ACCESS_UNAPPROVED
    assert resp.status_code == 200, f"Expected 200 OK, got: {resp.text}"
    data = resp.json()
    assert data["status"] == "COMPLETED"
    assert data["purpose"] == "GENERAL"


# ==============================================================================
# 2. LOAN_PROCESSING Analysis
# ==============================================================================
def test_02_loan_processing_analysis(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    doc_id = _upload_doc(test_client, headers, SAMPLE_DOC_TEXT, purpose="LOAN_PROCESSING")

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["applied_actions"]["PERSON"] == "TOKENIZE"
    assert data["applied_actions"]["PAN"] == "TOKENIZE"
    assert data["applied_actions"]["AADHAAR"] == "MASK"
    assert data["applied_actions"]["LOAN_AMOUNT"] == "ALLOW"
    assert data["applied_actions"]["ANNUAL_INCOME"] == "ALLOW"


# ==============================================================================
# 3. Ollama Model Selection
# ==============================================================================
def test_03_ollama_model_selection(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    with patch("documents.document_router.OllamaClient") as mock_cls:
        instance = mock_cls.return_value
        instance.list_models.return_value = ["qwen2.5:1.5b", "llama3.2:3b"]
        resp = test_client.get("/api/documents/llm-models?provider=ollama", headers=headers)

    assert resp.status_code == 200
    data = resp.json()
    assert data["provider"] == "ollama"
    assert data["available"] is True
    assert "qwen2.5:1.5b" in data["models"]
    assert len(data["models"]) == 2


# ==============================================================================
# 4. Ollama Connectivity Verification
# ==============================================================================
def test_04_ollama_connectivity(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    # Test error reporting when service cannot connect
    with patch("documents.document_router.OllamaClient") as mock_cls:
        instance = mock_cls.return_value
        instance.list_models.side_effect = ConnectionRefusedError("Connection refused to 127.0.0.1:11434")
        resp = test_client.get("/api/documents/llm-models?provider=ollama", headers=headers)

    assert resp.status_code == 200
    data = resp.json()
    assert data["provider"] == "ollama"
    assert data["available"] is False
    assert "unreachable" in data["error"].lower()


# ==============================================================================
# 5. Successful Ollama Analysis
# ==============================================================================
def test_05_successful_ollama_analysis(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    doc_id = _upload_doc(test_client, headers, SAMPLE_DOC_TEXT, purpose="LOAN_PROCESSING")

    mock_ollama = MagicMock()
    mock_ollama.provider_name = "ollama"
    mock_ollama.model_name = "qwen2.5:1.5b"
    mock_ollama.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_ollama):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "ollama", "model": "qwen2.5:1.5b"},
            headers=headers,
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "COMPLETED"
    assert data["provider"] == "ollama"
    assert data["model"] == "qwen2.5:1.5b"
    assert data["analysis"]["executive_summary"] is not None


# ==============================================================================
# 6. Ollama Unavailable Handling (No automatic switching)
# ==============================================================================
def test_06_ollama_unavailable(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    doc_id = _upload_doc(test_client, headers, SAMPLE_DOC_TEXT, purpose="LOAN_PROCESSING")

    mock_ollama = MagicMock()
    mock_ollama.provider_name = "ollama"
    mock_ollama.model_name = "qwen2.5:1.5b"
    mock_ollama.generate_content.side_effect = LLMServiceUnavailableError("Failed to connect to Ollama.")

    with patch("documents.processing_service.create_llm_provider", return_value=mock_ollama):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "ollama"},
            headers=headers,
        )

    assert resp.status_code == 503
    assert "LLM_SERVICE_UNAVAILABLE" in resp.json()["detail"]


# ==============================================================================
# 7. Complete Document Processing Verification
# ==============================================================================
def test_07_complete_document_processing(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    multi_sec_doc = (
        "SECTION A: Identification\nCustomer: Sunil Joshi\nPAN: ABCDE5678G\n\n"
        "SECTION B: Financials\nRequested: ₹1500000\nAnnual Income: ₹600000\n\n"
        "SECTION C: Notes\nApplicant is salaried at Infosys Ltd.\n"
    )
    doc_id = _upload_doc(test_client, headers, multi_sec_doc, purpose="LOAN_PROCESSING")

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 200
    prompt_sent = mock_provider.generate_content.call_args[0][0]
    assert "SECTION A: Identification" in prompt_sent
    assert "SECTION B: Financials" in prompt_sent
    assert "SECTION C: Notes" in prompt_sent


# ==============================================================================
# 8. Page-Wise Results Breakdown
# ==============================================================================
def test_08_pagewise_results(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    doc_id = _upload_doc(test_client, headers, SAMPLE_DOC_TEXT, purpose="LOAN_PROCESSING")

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 200
    data = resp.json()
    assert "page_analyses" in data
    assert data["page_analyses"] is not None
    assert len(data["page_analyses"]) >= 1

    first_page = data["page_analyses"][0]
    assert first_page["page_number"] == 1
    assert "detected_entities" in first_page
    assert "tokenized_entities" in first_page
    assert "masked_entities" in first_page
    assert "permitted_values" in first_page
    assert "page_observations" in first_page


# ==============================================================================
# 9. Privacy Enforcement (Global BLOCK & Zero Raw PII)
# ==============================================================================
def test_09_privacy_enforcement(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    # In CUSTOMER_SUPPORT purpose, AADHAAR is globally BLOCKed
    cs_doc = "Customer Contact: Phone +919876543210 with Aadhaar 123456789012"
    doc_id = _upload_doc(test_client, headers, cs_doc, purpose="CUSTOMER_SUPPORT")

    resp = test_client.post(
        f"/api/documents/{doc_id}/process",
        json={"purpose": "CUSTOMER_SUPPORT", "provider": "gemini"},
        headers=headers,
    )

    # Must be blocked by privacy policy because AADHAAR is forbidden for CUSTOMER_SUPPORT
    assert resp.status_code in (403, 422)
    assert "PRIVACY_POLICY_BLOCKED" in resp.json()["detail"] or "AADHAAR" in resp.json()["detail"]


# ==============================================================================
# 10. Accuracy, Precision & Recall Calculation Against Labeled Data
# ==============================================================================
def test_10_accuracy_precision_recall_labeled_data(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    resp = test_client.get("/api/documents/model-evaluation", headers=headers)
    assert resp.status_code == 200
    report = resp.json()
    assert report["available"] is True
    assert report["overall_accuracy"] > 0
    assert report["overall_precision"] > 0
    assert report["overall_recall"] > 0
    assert report["overall_f1"] > 0
    assert report["sample_count"] > 0
    assert len(report["entity_metrics"]) > 0


# ==============================================================================
# 11. Missing Ground-Truth Dataset Handling
# ==============================================================================
def test_11_missing_groundtruth_dataset_handling():
    evaluator = DetectionEvaluator()
    report = evaluator.evaluate(dataset_path="non_existent_dataset.json")
    assert report.available is False
    assert "Evaluation metrics unavailable — annotated ground-truth dataset required." in report.message


# ==============================================================================
# 12. Manual Review and Approval
# ==============================================================================
def test_12_manual_review_and_approval(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    doc_id = _upload_doc(test_client, headers, SAMPLE_DOC_TEXT, purpose="LOAN_PROCESSING")

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    # Approve analysis
    rev_resp = test_client.post(
        f"/api/documents/{doc_id}/review",
        json={
            "review_status": "APPROVED",
            "reviewer_notes": "Underwriting risk factors reviewed and accepted.",
            "acknowledged_risks": ["CREDIT_BURDEN"],
        },
        headers=headers,
    )
    assert rev_resp.status_code == 200
    assert rev_resp.json()["review_status"] == "APPROVED"


# ==============================================================================
# 13. PDF Generation (Only after review approval)
# ==============================================================================
def test_13_pdf_generation_after_approval(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    doc_id = _upload_doc(test_client, headers, SAMPLE_DOC_TEXT, purpose="LOAN_PROCESSING")

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    # Attempt PDF generation BEFORE approval -> Must fail 400
    pre_resp = test_client.get(f"/api/documents/{doc_id}/pdf-report", headers=headers)
    assert pre_resp.status_code == 400
    assert "APPROVED" in pre_resp.json()["detail"]

    # Now approve
    test_client.post(
        f"/api/documents/{doc_id}/review",
        json={"review_status": "APPROVED", "reviewer_notes": "Manual verification complete."},
        headers=headers,
    )

    # Attempt PDF generation AFTER approval -> Must succeed 200
    pdf_resp = test_client.get(f"/api/documents/{doc_id}/pdf-report", headers=headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF")


# ==============================================================================
# 14. PDF Privacy Validation (Zero Raw PII)
# ==============================================================================
def test_14_pdf_privacy_validation(test_client, enterprise_tenants):
    headers = enterprise_tenants["tenant_a"]["headers"]
    raw_secret_name = "Anand Vardhan"
    raw_secret_pan = "ABCDE9999Z"
    doc_text = f"Applicant: {raw_secret_name}, PAN: {raw_secret_pan}, Requested: ₹300000"
    doc_id = _upload_doc(test_client, headers, doc_text, purpose="LOAN_PROCESSING")

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    test_client.post(
        f"/api/documents/{doc_id}/review",
        json={"review_status": "APPROVED", "reviewer_notes": "Reviewed and cleared."},
        headers=headers,
    )

    pdf_resp = test_client.get(f"/api/documents/{doc_id}/pdf-report", headers=headers)
    assert pdf_resp.status_code == 200

    pdf_bytes_str = pdf_resp.content.decode("latin-1", errors="ignore")
    # Verify raw secrets are never leaked into the PDF document stream
    assert raw_secret_name not in pdf_bytes_str
    assert raw_secret_pan not in pdf_bytes_str


# ==============================================================================
# 15. Cross-Tenant Data Isolation
# ==============================================================================
def test_15_tenant_isolation(test_client, enterprise_tenants):
    headers_a = enterprise_tenants["tenant_a"]["headers"]
    headers_b = enterprise_tenants["tenant_b"]["headers"]

    doc_id_a = _upload_doc(test_client, headers_a, SAMPLE_DOC_TEXT, purpose="LOAN_PROCESSING")

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(MOCK_VALID_LLM_JSON)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        test_client.post(
            f"/api/documents/{doc_id_a}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers_a,
        )

    # Tenant B tries to fetch analysis of Tenant A's document -> 404
    resp_b_ana = test_client.get(f"/api/documents/{doc_id_a}/analysis", headers=headers_b)
    assert resp_b_ana.status_code == 404

    # Tenant B tries to download PDF of Tenant A's document -> 404
    resp_b_pdf = test_client.get(f"/api/documents/{doc_id_a}/pdf-report", headers=headers_b)
    assert resp_b_pdf.status_code == 404
