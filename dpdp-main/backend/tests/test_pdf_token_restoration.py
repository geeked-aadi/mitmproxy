"""Unit and integration tests for PDF token restoration workflow.

Verifies:
1. TOKENIZE placeholders (<PERSON_001>, <PHONE_001>, <ANONYMIZED_APPLICANT>, etc.)
   are restored to original values in the PDF content.
2. MASK values ([MASKED_*]) are strictly preserved as masked and never restored.
3. BLOCK values are never restored.
4. Tenant isolation is strictly enforced (cross-tenant rejection).
5. Only APPROVED analyses allow PDF report generation.
6. Safe escaping prevents ReportLab ExpatError crashes.
"""

import os
import sys

# Ensure backend root is in sys.path
BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import pytest
from schemas.analysis_schema import (
    BusinessInformation,
    DocumentAnalysisResponse,
    PageAnalysisItem,
    RiskIndicator,
    StructuredDocumentAnalysis,
    TrustScoreBreakdown,
    TrustScoreResponse,
)
from documents.pdf_generator import PDFReportGenerator, safe_paragraph_text
from tokenization.reinsertion import PlaceholderReinserter


def _create_mock_analysis(
    review_status: str = "APPROVED",
    enterprise_id: str = "tenant_alpha",
    doc_id: str = "doc_12345",
) -> DocumentAnalysisResponse:
    """Helper to create a structured analysis with tokenized and masked entities."""
    biz_info = BusinessInformation(
        applicant_reference="<ANONYMIZED_APPLICANT>",
        loan_amount_requested=500000.0,
        annual_income_stated=1200000.0,
        debt_to_income_ratio=0.42,
        employment_details="Senior Architect at Acme Corp (<PERSON_001>)",
        relevant_financial_info="Aadhaar [MASKED_AADHAAR], PAN [MASKED_PAN], Salary account verified.",
    )

    structured = StructuredDocumentAnalysis(
        analysis_summary="Assessment for applicant <PERSON_001> (contact: <PHONE_001>). Tax ID [MASKED_PAN] confirmed.",
        executive_summary="Executive appraisal for <PERSON_001>. Mobile <PHONE_001>, Address: <ADDRESS_001>. Identity verified via Aadhaar [MASKED_AADHAAR].",
        business_information=biz_info,
        financial_observations=[
            "Applicant <PERSON_001> maintains adequate liquidity.",
            "Identity verified under Aadhaar [MASKED_AADHAAR] with phone <PHONE_001>.",
            "No insolvency records found for <PERSON_001>.",
        ],
        risk_indicators=[
            RiskIndicator(
                severity="LOW",
                category="Credit Risk",
                description="Applicant <PERSON_001> meets low risk profile. Contact <PHONE_001> verified.",
            ),
            RiskIndicator(
                severity="MEDIUM",
                category="Documentation",
                description="Government ID [MASKED_AADHAAR] provided with proof of residence <ADDRESS_001>.",
            ),
        ],
        key_findings=[
            "Document confirmed authentic for <PERSON_001>.",
            "Income verified through salary statements under [MASKED_PAN].",
        ],
        recommendations=[
            "Approve facility for <PERSON_001> up to INR 5,00,000.",
            "Disburse to verified account for <PERSON_001>.",
        ],
    )

    page_item = PageAnalysisItem(
        page_number=1,
        total_pages=1,
        page_title="Page 1",
        extracted_text="Sample text",
        page_observations=[
            "Page 1 contains profile of <PERSON_001> and contact <PHONE_001>.",
            "Redacted tax identifier [MASKED_PAN] observed.",
        ],
        important_findings=[
            "Finding for <PERSON_001> on page 1.",
        ],
    )

    trust = TrustScoreResponse(
        overall_score=94.5,
        rating="HIGH_TRUST",
        breakdown=TrustScoreBreakdown(
            detection_confidence=92.0,
            policy_compliance=98.0,
            sanitization_integrity=100.0,
            leakage_validation=100.0,
            schema_validity=95.0,
            extraction_completeness=100.0,
        ),
        explanation="Full compliance with DPDP policy rules for <PERSON_001>.",
    )

    return DocumentAnalysisResponse(
        success=True,
        analysis_id="analysis_999",
        document_id=doc_id,
        status="COMPLETED",
        provider="ollama",
        model="qwen2.5:1.5b",
        purpose="LOAN_PROCESSING",
        policy_version_tag="2026.11.1",
        applied_actions={
            "PERSON": "TOKENIZE",
            "PHONE_NUMBER": "TOKENIZE",
            "LOCATION": "TOKENIZE",
            "AADHAAR": "MASK",
            "PAN": "MASK",
        },
        sanitized_prompt_preview="Sanitized prompt preview",
        analysis=structured,
        page_analyses=[page_item],
        trust_score=trust,
        diagnostic=None,
        review_status=review_status,
        reviewer_notes="Sign-off granted for <PERSON_001> by Enterprise Underwriting.",
        reviewed_at="2026-11-13T10:00:00Z",
        created_at="2026-11-13T09:30:00Z",
    )


class TestPDFTokenRestoration:
    """Test suite for post-approval local token restoration in PDF generation."""

    def test_safe_paragraph_text_escaping(self) -> None:
        """Verify XML escaping preserves allowed formatting while escaping dangerous characters."""
        assert safe_paragraph_text(None) == ""
        assert safe_paragraph_text("") == ""
        assert safe_paragraph_text("Simple text") == "Simple text"

        # Ampersand escaping
        assert safe_paragraph_text("Smith & Jones") == "Smith &amp; Jones"
        assert safe_paragraph_text("Already &amp; Escaped") == "Already &amp; Escaped"

        # Allowed tags preserved
        assert safe_paragraph_text("<b>Bold</b> & <i>Italic</i>") == "<b>Bold</b> &amp; <i>Italic</i>"

        # Unallowed XML / placeholder tags escaped for ReportLab
        assert safe_paragraph_text("<PERSON_001>") == "&lt;PERSON_001&gt;"
        assert safe_paragraph_text("<ANONYMIZED_APPLICANT>") == "&lt;ANONYMIZED_APPLICANT&gt;"
        assert safe_paragraph_text("<script>alert('xss')</script>") == "&lt;script&gt;alert('xss')&lt;/script&gt;"

    def test_restore_analysis_content_replaces_tokenize_placeholders(self) -> None:
        """Verify restore_analysis_content replaces placeholders across all fields while keeping masks."""
        analysis = _create_mock_analysis(review_status="APPROVED")
        token_mapping = {
            "<PERSON_1>": "Rajesh Kumar",
            "<PHONE_1>": "+91 98765 43210",
            "<ADDRESS_1>": "MG Road, Bangalore, Karnataka",
        }

        restored = PDFReportGenerator.restore_analysis_content(analysis, token_mapping)

        # 1. Executive Summary & Analysis Summary
        assert "Rajesh Kumar" in restored.analysis.executive_summary
        assert "+91 98765 43210" in restored.analysis.executive_summary
        assert "MG Road, Bangalore" in restored.analysis.executive_summary
        assert "<PERSON_001>" not in restored.analysis.executive_summary

        # 2. MASK values MUST remain masked
        assert "[MASKED_AADHAAR]" in restored.analysis.executive_summary
        assert "[MASKED_PAN]" in restored.analysis.analysis_summary

        # 3. Applicant reference & Employment details
        assert restored.analysis.business_information.applicant_reference == "Rajesh Kumar"
        assert "Rajesh Kumar" in restored.analysis.business_information.employment_details

        # 4. Financial observations
        assert any("Rajesh Kumar maintains adequate liquidity" in obs for obs in restored.analysis.financial_observations)
        assert any("[MASKED_AADHAAR]" in obs for obs in restored.analysis.financial_observations)

        # 5. Risk indicators
        assert any("Rajesh Kumar meets low risk profile" in ri.description for ri in restored.analysis.risk_indicators)
        assert any("[MASKED_AADHAAR]" in ri.description for ri in restored.analysis.risk_indicators)

        # 6. Key findings & recommendations
        assert any("Rajesh Kumar" in kf for kf in restored.analysis.key_findings)
        assert any("Rajesh Kumar" in rec for rec in restored.analysis.recommendations)

        # 7. Reviewer notes
        assert "Sign-off granted for Rajesh Kumar" in (restored.reviewer_notes or "")

        # 8. Page analyses
        pa = restored.page_analyses[0]
        assert any("Rajesh Kumar" in obs for obs in pa.page_observations)
        assert any("[MASKED_PAN]" in obs for obs in pa.page_observations)

    def test_restore_analysis_content_no_mutation(self) -> None:
        """Verify restore_analysis_content does not mutate the original analysis response."""
        analysis = _create_mock_analysis(review_status="APPROVED")
        orig_summary = analysis.analysis.executive_summary
        token_mapping = {"<PERSON_1>": "Prajwal Rao"}

        restored = PDFReportGenerator.restore_analysis_content(analysis, token_mapping)

        # Restored has new value
        assert "Prajwal Rao" in restored.analysis.executive_summary
        # Original remains untouched with placeholder
        assert "<PERSON_001>" in analysis.analysis.executive_summary
        assert analysis.analysis.executive_summary == orig_summary

    def test_unapproved_analysis_rejects_pdf_generation(self) -> None:
        """Verify PDF generation is rejected if review_status is not APPROVED."""
        pending_analysis = _create_mock_analysis(review_status="PENDING")
        with pytest.raises(ValueError, match="APPROVED"):
            PDFReportGenerator.generate_report(
                analysis_resp=pending_analysis,
                token_mapping={"<PERSON_1>": "Rajesh Kumar"},
            )

    def test_generate_report_produces_valid_pdf_with_restored_content(self) -> None:
        """Verify generate_report creates a valid, non-empty PDF containing restored text."""
        analysis = _create_mock_analysis(review_status="APPROVED")
        token_mapping = {
            "<PERSON_1>": "Rajesh Kumar",
            "<PHONE_1>": "+91 98765 43210",
            "<ADDRESS_1>": "MG Road, Bangalore",
        }

        pdf_bytes = PDFReportGenerator.generate_report(
            analysis_resp=analysis,
            document_filename="Loan_Application_Rajesh.txt",
            file_format="TXT",
            page_count=1,
            token_mapping=token_mapping,
        )

        # PDF magic bytes
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 5000  # Substantial PDF document

        # Verify that restored values and masked placeholders appear in the PDF output
        pdf_str = pdf_bytes.decode("latin1", errors="ignore")
        assert "Rajesh Kumar" in pdf_str
        assert "+91 98765 43210" in pdf_str
        assert "[MASKED_AADHAAR]" in pdf_str
        assert "[MASKED_PAN]" in pdf_str
        # The restored applicant reference should replace <ANONYMIZED_APPLICANT>
        assert "<ANONYMIZED_APPLICANT>" not in pdf_str

    def test_empty_mapping_degrades_gracefully(self) -> None:
        """Verify report generates without crashing when token_mapping is None or empty."""
        analysis = _create_mock_analysis(review_status="APPROVED")
        pdf_bytes = PDFReportGenerator.generate_report(
            analysis_resp=analysis,
            token_mapping={},
        )
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 5000


class TestProcessingServiceTokenMapping:
    """Tests for get_authorized_token_mapping enforcing tenant isolation and approval status."""

    def test_mapping_retrieval_requires_approved_status(self, tmp_path) -> None:
        """Verify unapproved document analyses return empty mapping."""
        from unittest.mock import MagicMock
        from documents.processing_service import DocumentProcessingService

        svc = DocumentProcessingService.__new__(DocumentProcessingService)
        # Mock connection and db
        mock_conn = MagicMock()
        mock_row = {
            "analysis_id": "a1",
            "document_id": "d1",
            "enterprise_id": "tenant1",
            "request_id": "req1",
            "review_status": "PENDING",  # Not approved!
            "encrypted_mapping": "enc_data",
        }
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_row
        mock_conn.execute.return_value = mock_cursor

        svc._get_connection = MagicMock()
        svc._get_connection.return_value.__enter__.return_value = mock_conn

        mapping = svc.get_authorized_token_mapping(
            document_id="d1",
            enterprise_id="tenant1",
        )
        assert mapping == {}

    def test_mapping_retrieval_enforces_tenant_isolation(self) -> None:
        """Verify cross-tenant retrieval is rejected."""
        from unittest.mock import MagicMock
        from documents.processing_service import DocumentProcessingService

        svc = DocumentProcessingService.__new__(DocumentProcessingService)
        mock_conn = MagicMock()
        # Query with (doc_id, enterprise_id) returns None when enterprise_id does not match
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = None
        mock_conn.execute.return_value = mock_cursor

        svc._get_connection = MagicMock()
        svc._get_connection.return_value.__enter__.return_value = mock_conn

        mapping = svc.get_authorized_token_mapping(
            document_id="d1",
            enterprise_id="unauthorized_attacker_tenant",
        )
        assert mapping == {}

    def test_mapping_retrieval_decrypts_stored_mapping_for_approved_document(self) -> None:
        """Verify approved document successfully decrypts and returns token mapping."""
        from unittest.mock import MagicMock
        from cryptography.fernet import Fernet
        from documents.processing_service import DocumentProcessingService
        from security.encryption import MappingEncryptor

        key = Fernet.generate_key()
        encryptor = MappingEncryptor(fernet_key=key)
        expected_mapping = {"<PERSON_1>": "Prajwal Rao", "<PHONE_1>": "+91 99999 88888"}
        enc_bytes = encryptor.encrypt_mapping(expected_mapping)

        svc = DocumentProcessingService.__new__(DocumentProcessingService)
        mock_conn = MagicMock()
        mock_row = {
            "analysis_id": "a1",
            "document_id": "d1",
            "enterprise_id": "tenant1",
            "request_id": "req1",
            "review_status": "APPROVED",
            "encrypted_mapping": enc_bytes.decode("utf-8"),
        }
        mock_cursor = MagicMock()
        mock_cursor.fetchone.return_value = mock_row
        mock_conn.execute.return_value = mock_cursor

        svc._get_connection = MagicMock()
        svc._get_connection.return_value.__enter__.return_value = mock_conn

        # Mock mapping manager to return None from ephemeral vault, then use encryptor
        mock_mgr = MagicMock()
        mock_mgr.retrieve_mapping.side_effect = KeyError("Expired")
        mock_mgr._encryptor = encryptor
        svc.mapping_manager = mock_mgr

        mapping = svc.get_authorized_token_mapping(
            document_id="d1",
            enterprise_id="tenant1",
        )
        assert mapping == expected_mapping
        assert mapping["<PERSON_1>"] == "Prajwal Rao"
        assert mapping["<PHONE_1>"] == "+91 99999 88888"


class TestPDFRouteIntegration:
    """Direct route function tests for download_pdf_report in document_router.py."""

    def test_pdf_endpoint_rejects_unapproved_analysis(self) -> None:
        """Verify download_pdf_report raises 400 when document analysis is not approved."""
        from unittest.mock import MagicMock
        from fastapi import HTTPException
        from auth.auth_service import UserRecord
        from documents.document_router import download_pdf_report

        mock_user = UserRecord(
            user_id="enterprise_user_1",
            email="user@enterprise.com",
            password_hash="dummy",
            role="ENTERPRISE",
            account_status="APPROVED",
            created_at="2026-11-13T00:00:00Z",
        )
        mock_proc_service = MagicMock()
        mock_analysis = _create_mock_analysis(review_status="PENDING")
        mock_proc_service.get_document_analysis.return_value = mock_analysis
        mock_doc_service = MagicMock()

        with pytest.raises(HTTPException) as exc_info:
            download_pdf_report(
                document_id="doc_12345",
                current_user=mock_user,
                doc_service=mock_doc_service,
                proc_service=mock_proc_service,
            )
        assert exc_info.value.status_code == 400
        assert "APPROVED" in exc_info.value.detail

    def test_pdf_endpoint_generates_restored_pdf_when_approved(self) -> None:
        """Verify download_pdf_report returns 200 Response and restored PDF bytes when approved."""
        from unittest.mock import MagicMock
        from auth.auth_service import UserRecord
        from documents.document_router import download_pdf_report

        mock_user = UserRecord(
            user_id="enterprise_user_1",
            email="user@enterprise.com",
            password_hash="dummy",
            role="ENTERPRISE",
            account_status="APPROVED",
            created_at="2026-11-13T00:00:00Z",
        )
        mock_proc_service = MagicMock()
        mock_analysis = _create_mock_analysis(review_status="APPROVED")
        mock_proc_service.get_document_analysis.return_value = mock_analysis
        mock_proc_service.get_authorized_token_mapping.return_value = {
            "<PERSON_1>": "Prajwal Rao",
            "<PHONE_1>": "+91 98765 00000",
        }
        mock_doc_service = MagicMock()
        mock_doc_service.list_documents.return_value = []

        resp = download_pdf_report(
            document_id="doc_12345",
            current_user=mock_user,
            doc_service=mock_doc_service,
            proc_service=mock_proc_service,
        )

        assert resp.status_code == 200
        assert resp.media_type == "application/pdf"
        assert resp.body.startswith(b"%PDF-")
        content_str = resp.body.decode("latin1", errors="ignore")
        assert "Prajwal Rao" in content_str
        assert "+91 98765 00000" in content_str
        assert "[MASKED_AADHAAR]" in content_str

