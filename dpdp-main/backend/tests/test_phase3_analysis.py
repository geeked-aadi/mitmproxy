"""Comprehensive tests for Phase 3: LLM Analysis Display & Diagnostics."""

import json
from unittest.mock import MagicMock, patch
import uuid
import pytest
from fastapi.testclient import TestClient

from auth.auth_service import AuthService
from auth.jwt_handler import JWTHandler
from llm.exceptions import (
    LLMConfigurationError,
    LLMServiceUnavailableError,
    LLMTimeoutError,
)
from main import app
from schemas.analysis_schema import (
    BusinessInformation,
    DiagnosticFailureInfo,
    RiskIndicator,
    StructuredDocumentAnalysis,
)


@pytest.fixture(scope="module")
def test_client():
    """Create a module-scoped FastAPI TestClient."""
    with TestClient(app) as client:
        yield client


@pytest.fixture(scope="module")
def enterprise_auth(test_client):
    """Provision an approved enterprise user with LOAN_PROCESSING permissions."""
    jwt_handler = JWTHandler()
    uid = f"phase3-{uuid.uuid4().hex[:8]}"

    auth_svc: AuthService = app.state.auth_service
    user = auth_svc.register_enterprise(f"{uid}@corp.local", "Password#12345")
    auth_svc.set_account_status(user.user_id, "APPROVED")
    admin = auth_svc.provision_admin(f"admin-{uid}@minearena.internal", "AdminPass#12345")

    access_svc = app.state.access_service
    req = access_svc.create_access_request(
        enterprise_id=user.user_id,
        purpose="LOAN_PROCESSING",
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
        justification="Phase 3 automated validation tests.",
    )
    access_svc.approve_request(
        request_id=req.request_id,
        admin_user_id=admin.user_id,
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

    token = jwt_handler.create_access_token(user.user_id, email=user.email, role="ENTERPRISE")
    return {
        "user_id": user.user_id,
        "token": token,
        "headers": {"Authorization": f"Bearer {token}"},
    }


def _upload_test_document(test_client, headers, content: str) -> str:
    """Helper to upload a test document and return its document_id."""
    res = test_client.post(
        "/api/documents/upload",
        files={"file": ("applicant_record.txt", content.encode("utf-8"), "text/plain")},
        data={"purpose": "LOAN_PROCESSING"},
        headers=headers,
    )
    assert res.status_code == 201, f"Upload failed: {res.text}"
    return res.json()["document_id"]


SAMPLE_LOAN_DOC = (
    "Applicant: Rajesh Verma\n"
    "PAN: ABCDE1234F\n"
    "Aadhaar: 234567890123\n"
    "Requested Loan Amount: ₹750000\n"
    "Stated Annual Income: ₹250000\n"
    "Employer: Tech Corp India\n"
    "Notes: Applicant has 3 active personal loans.\n"
)


def test_gemini_analysis_success(test_client, enterprise_auth):
    """Test successful document analysis with Gemini provider generating all 7 sections."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    mock_llm_json = {
        "analysis_summary": "Comprehensive underwriting analysis for applicant <PERSON_1>.",
        "executive_summary": "The applicant <PERSON_1> requests ₹750,000 with debt-to-income ratio of 3.0.",
        "business_information": {
            "applicant_reference": "<PERSON_1>",
            "loan_amount_requested": 750000.0,
            "annual_income_stated": 250000.0,
            "debt_to_income_ratio": 3.0,
            "employment_details": "Tech Corp India",
            "relevant_financial_info": "Documented annual income of 250000.0",
            "additional_extracted_attributes": {"employer": "Tech Corp India"},
        },
        "financial_observations": [
            "Requested principal is 3.0x annual stated income.",
            "Stated annual income is ₹250,000.",
        ],
        "key_findings": [
            "High leverage relative to stated salary.",
            "Applicant has 3 existing active credit facilities.",
        ],
        "risk_indicators": [
            {
                "severity": "HIGH",
                "category": "CREDIT_BURDEN",
                "description": "Debt burden exceeds acceptable underwriting guidelines.",
            }
        ],
        "recommendations": [
            "Request 6 months of verified bank statements.",
            "Require co-applicant or guarantor.",
        ],
        "processing_status": "COMPLETED",
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "COMPLETED"
    assert data["provider"] == "gemini"

    # Verify structured analysis content
    analysis = data["analysis"]
    assert analysis["executive_summary"] == "The applicant <PERSON_1> requests ₹750,000 with debt-to-income ratio of 3.0."
    assert analysis["business_information"]["applicant_reference"] == "<PERSON_1>"
    assert analysis["business_information"]["loan_amount_requested"] == 750000.0
    assert analysis["business_information"]["employment_details"] == "Tech Corp India"
    assert len(analysis["financial_observations"]) == 2
    assert len(analysis["key_findings"]) == 2
    assert len(analysis["risk_indicators"]) == 1
    assert analysis["risk_indicators"][0]["severity"] == "HIGH"
    assert len(analysis["recommendations"]) == 2

    # Verify trust score breakdown
    assert data["trust_score"] is not None
    assert data["trust_score"]["overall_score"] > 80.0
    assert data["trust_score"]["breakdown"]["policy_compliance"] == 100.0


def test_ollama_analysis_success(test_client, enterprise_auth):
    """Test successful document analysis with Ollama provider."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    mock_llm_json = {
        "analysis_summary": "Ollama local model credit risk assessment.",
        "executive_summary": "Underwriting evaluation performed locally.",
        "business_information": {
            "applicant_reference": "<PERSON_1>",
            "loan_amount_requested": 750000.0,
            "annual_income_stated": 250000.0,
            "debt_to_income_ratio": 3.0,
            "employment_details": "Tech Corp India",
            "relevant_financial_info": "Not available in the document",
            "additional_extracted_attributes": {},
        },
        "financial_observations": ["Stated income verified against salary slips."],
        "key_findings": ["No prior defaults mentioned."],
        "risk_indicators": [
            {
                "severity": "MEDIUM",
                "category": "INCOME_VERIFICATION",
                "description": "Salary verification requires Form 16.",
            }
        ],
        "recommendations": ["Sanction conditional on employer verification."],
        "processing_status": "COMPLETED",
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "ollama"
    mock_provider.model_name = "qwen2.5:7b"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "ollama"},
            headers=headers,
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "COMPLETED"
    assert data["provider"] == "ollama"
    assert data["model"] == "qwen2.5:7b"


def test_structured_response_parsing_markdown_and_conversational(test_client, enterprise_auth):
    """Test that responses wrapped in markdown code fences and conversational preamble are parsed cleanly."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    inner_json = {
        "analysis_summary": "Parsed from conversational response.",
        "executive_summary": "Parsed successfully from markdown code block.",
        "business_information": {
            "applicant_reference": "<PERSON_1>",
            "loan_amount_requested": 750000.0,
            "annual_income_stated": 250000.0,
            "debt_to_income_ratio": 3.0,
        },
        "financial_observations": ["Income verified."],
        "key_findings": ["Valid application."],
        "risk_indicators": [],
        "recommendations": ["Proceed with document collection."],
        "processing_status": "COMPLETED",
    }

    raw_response = (
        "Here is the detailed risk analysis for the applicant:\n\n"
        "```json\n"
        f"{json.dumps(inner_json, indent=2)}\n"
        "```\n\n"
        "Let me know if you need any additional underwriting metrics."
    )

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = raw_response

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "COMPLETED"
    assert data["analysis"]["executive_summary"] == "Parsed successfully from markdown code block."


def test_stringified_and_formatted_numbers(test_client, enterprise_auth):
    """Test that formatted monetary strings like '$750,000' or '₹250,000' are converted to floats."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    mock_llm_json = {
        "analysis_summary": "Formatted numbers test.",
        "business_information": {
            "applicant_reference": "<PERSON_1>",
            "loan_amount_requested": "$750,000",
            "annual_income_stated": "₹250,000.50",
            "debt_to_income_ratio": "3.00",
        },
        "financial_observations": ["Parsed formatted values."],
        "risk_indicators": [
            {
                "severity": "low",  # Lowercase test
                "category": "VERIFICATION",
                "description": "Minor discrepancy in round numbers.",
            }
        ],
        "recommendations": [],
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["analysis"]["business_information"]["loan_amount_requested"] == 750000.0
    assert data["analysis"]["business_information"]["annual_income_stated"] == 250000.5
    assert data["analysis"]["business_information"]["debt_to_income_ratio"] == 3.0
    assert data["analysis"]["risk_indicators"][0]["severity"] == "LOW"


def test_missing_optional_fields_fallback(test_client, enterprise_auth):
    """Test that omitted or null optional fields receive sensible defaults."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    sparse_json = {
        "analysis_summary": "Minimal response test.",
        "business_information": {
            "applicant_reference": "<PERSON_1>",
        },
        "financial_observations": [],
        "risk_indicators": [],
        "recommendations": [],
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(sparse_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 200
    data = resp.json()
    biz = data["analysis"]["business_information"]
    assert biz["employment_details"] == "Not available in the document"
    assert biz["relevant_financial_info"] == "Not available in the document"
    assert data["analysis"]["executive_summary"] == "Minimal response test."


def test_invalid_json_repair_failure_and_persistence(test_client, enterprise_auth):
    """Test that invalid JSON causes a 422 error and persists a diagnostic failure record."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = "This is not JSON at all and cannot be repaired."

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 422
    assert "RESPONSE_SCHEMA_INVALID" in resp.json()["detail"]

    # Verify that the diagnostic failure record was persisted
    get_resp = test_client.get(f"/api/documents/{doc_id}/analysis", headers=headers)
    assert get_resp.status_code == 200
    stored = get_resp.json()
    assert stored["status"] == "FAILED_SCHEMA_VALIDATION"
    assert stored["diagnostic"] is not None
    assert stored["diagnostic"]["error_code"] == "RESPONSE_SCHEMA_INVALID"
    assert stored["diagnostic"]["stage"] == "SCHEMA_VALIDATION"
    assert "Recommended action" in resp.json()["detail"]


def test_provider_timeout_diagnostic(test_client, enterprise_auth):
    """Test that an LLM timeout produces a 504 with structured diagnostics without leaking traces."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.side_effect = LLMTimeoutError("Gemini API timed out after 30 seconds.")

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 504
    detail = resp.json()["detail"]
    assert "LLM_TIMEOUT" in detail
    assert "Traceback" not in detail

    # Verify persisted diagnostic record
    get_resp = test_client.get(f"/api/documents/{doc_id}/analysis", headers=headers)
    assert get_resp.status_code == 200
    stored = get_resp.json()
    assert stored["status"] == "FAILED"
    assert stored["diagnostic"]["error_code"] == "LLM_TIMEOUT"
    assert stored["diagnostic"]["stage"] == "LLM_EXECUTION"


def test_provider_auth_failure_diagnostic(test_client, enterprise_auth):
    """Test that LLMConfigurationError produces a 503 with helpful remediation and no leaked secrets."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.side_effect = LLMConfigurationError("Missing GEMINI_API_KEY environment variable.")

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 503
    detail = resp.json()["detail"]
    assert "LLM_UNCONFIGURED" in detail

    get_resp = test_client.get(f"/api/documents/{doc_id}/analysis", headers=headers)
    assert get_resp.status_code == 200
    stored = get_resp.json()
    assert stored["diagnostic"]["error_code"] == "LLM_UNCONFIGURED"
    assert stored["diagnostic"]["stage"] == "LLM_CONFIGURATION"


def test_ollama_unavailable_diagnostic(test_client, enterprise_auth):
    """Test that LLMServiceUnavailableError for Ollama produces a 503 with service remediation."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    mock_provider = MagicMock()
    mock_provider.provider_name = "ollama"
    mock_provider.model_name = "qwen2.5:7b"
    mock_provider.generate_content.side_effect = LLMServiceUnavailableError("Failed to connect to Ollama at http://127.0.0.1:11434")

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "ollama"},
            headers=headers,
        )

    assert resp.status_code == 503
    detail = resp.json()["detail"]
    assert "LLM_SERVICE_UNAVAILABLE" in detail

    get_resp = test_client.get(f"/api/documents/{doc_id}/analysis", headers=headers)
    assert get_resp.status_code == 200
    stored = get_resp.json()
    assert stored["diagnostic"]["error_code"] == "LLM_SERVICE_UNAVAILABLE"
    assert stored["diagnostic"]["stage"] == "LLM_CONNECTION"


def test_full_sanitized_document_processed(test_client, enterprise_auth):
    """Verify that the full multi-section sanitized document is sent to the LLM prompt."""
    headers = enterprise_auth["headers"]
    large_doc = (
        "SECTION 1: Applicant Demographics\n"
        "Customer Name: Amit Patel\n"
        "PAN: ABCDE5678G\n\n"
        "SECTION 2: Financial Assessment\n"
        "Stated Annual Income: ₹1200000\n"
        "Requested Loan Amount: ₹3500000\n\n"
        "SECTION 3: Employment History\n"
        "Current Employer: Enterprise Analytics Solutions Pvt Ltd\n"
        "Tenure: 4 years\n\n"
        "SECTION 4: Declarations and Disclosures\n"
        "The applicant declares no pending litigation or non-performing assets.\n"
    )
    doc_id = _upload_test_document(test_client, headers, large_doc)

    mock_llm_json = {
        "analysis_summary": "Full document verified.",
        "executive_summary": "Full document processed.",
        "business_information": {
            "applicant_reference": "<PERSON_1>",
            "loan_amount_requested": 3500000.0,
            "annual_income_stated": 1200000.0,
            "debt_to_income_ratio": 2.92,
        },
        "financial_observations": ["3.5M requested against 1.2M income."],
        "key_findings": ["All 4 sections parsed."],
        "risk_indicators": [],
        "recommendations": ["Approve subject to verification."],
        "processing_status": "COMPLETED",
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )

    assert resp.status_code == 200
    sent_prompt = mock_provider.generate_content.call_args[0][0]
    # Verify that all 4 sections are in the sent prompt
    assert "SECTION 1: Applicant Demographics" in sent_prompt
    assert "SECTION 2: Financial Assessment" in sent_prompt
    assert "SECTION 3: Employment History" in sent_prompt
    assert "SECTION 4: Declarations and Disclosures" in sent_prompt
    # Verify raw PII was not present in the sent prompt
    assert "Amit Patel" not in sent_prompt
    assert "ABCDE5678G" not in sent_prompt
    # Verify tokens/allowed cleartext are present
    assert "<PERSON_1>" in sent_prompt
    assert "<PAN_1>" in sent_prompt
    assert "3500000" in sent_prompt
    assert "1200000" in sent_prompt


def test_analysis_persistence_and_page_refresh_retrieval(test_client, enterprise_auth):
    """Test that completed analysis is permanently persisted and reloaded by GET /analysis."""
    headers = enterprise_auth["headers"]
    doc_id = _upload_test_document(test_client, headers, SAMPLE_LOAN_DOC)

    mock_llm_json = {
        "analysis_summary": "Persistence verification test.",
        "executive_summary": "Executive summary for persistence test.",
        "business_information": {
            "applicant_reference": "<PERSON_1>",
            "loan_amount_requested": 750000.0,
            "annual_income_stated": 250000.0,
            "debt_to_income_ratio": 3.0,
            "employment_details": "Tech Corp India",
            "relevant_financial_info": "Documented earnings",
            "additional_extracted_attributes": {},
        },
        "financial_observations": ["Financial observation 1."],
        "key_findings": ["Key finding 1."],
        "risk_indicators": [
            {
                "severity": "LOW",
                "category": "VERIFICATION",
                "description": "Risk indicator 1.",
            }
        ],
        "recommendations": ["Recommendation 1."],
        "processing_status": "COMPLETED",
    }

    mock_provider = MagicMock()
    mock_provider.provider_name = "gemini"
    mock_provider.model_name = "gemini-3.8-flash"
    mock_provider.generate_content.return_value = json.dumps(mock_llm_json)

    with patch("documents.processing_service.create_llm_provider", return_value=mock_provider):
        proc_resp = test_client.post(
            f"/api/documents/{doc_id}/process",
            json={"purpose": "LOAN_PROCESSING", "provider": "gemini"},
            headers=headers,
        )
    assert proc_resp.status_code == 200

    # Simulate subsequent GET call (as frontend page refresh does)
    get_resp = test_client.get(f"/api/documents/{doc_id}/analysis", headers=headers)
    assert get_resp.status_code == 200
    stored = get_resp.json()
    assert stored["document_id"] == doc_id
    assert stored["status"] == "COMPLETED"
    assert stored["analysis"]["executive_summary"] == "Executive summary for persistence test."
    assert stored["analysis"]["business_information"]["loan_amount_requested"] == 750000.0
    assert stored["analysis"]["risk_indicators"][0]["category"] == "VERIFICATION"
    assert stored["trust_score"]["overall_score"] > 80.0
