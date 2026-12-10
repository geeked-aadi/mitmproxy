"""Comprehensive tests for M10 Document Upload, Extraction, and Intelligent Detection."""

import io
import json
import zipfile
from fastapi.testclient import TestClient
import openpyxl
from pypdf import PdfWriter
import docx
import pytest

from auth.dependencies import get_access_service, get_auth_service
from documents.file_validator import (
    FileValidationError,
    sanitize_filename,
    validate_file_metadata,
    validate_magic_bytes_and_structure,
)
from documents.business_recognizers import BusinessFieldRecognizer
from main import app


def _create_test_pdf_bytes(text: str) -> bytes:
    """Generate in-memory valid PDF bytes."""
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    # Write some basic PDF stream
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _create_test_docx_bytes(paragraphs: list[str], table_rows: list[list[str]] = None) -> bytes:
    """Generate in-memory valid DOCX bytes."""
    doc = docx.Document()
    for p in paragraphs:
        doc.add_paragraph(p)
    if table_rows:
        table = doc.add_table(rows=len(table_rows), cols=len(table_rows[0]))
        for r_idx, row in enumerate(table_rows):
            for c_idx, val in enumerate(row):
                table.cell(r_idx, c_idx).text = val
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _create_test_xlsx_bytes(sheet_name: str, rows: list[list[str]]) -> bytes:
    """Generate in-memory valid XLSX bytes."""
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = sheet_name
    for r in rows:
        ws.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _create_test_zip_bomb() -> bytes:
    """Generate a small zip bomb with excessive uncompressed size."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # 60 MB uncompressed from zeroes
        zf.writestr("[Content_Types].xml", b"x" * (60 * 1024 * 1024))
        zf.writestr("word/document.xml", b"test")
    return buf.getvalue()


def _create_macro_enabled_docx() -> bytes:
    """Generate a fake macro-enabled docx with vbaProject.bin."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", b"<Types/>")
        zf.writestr("word/document.xml", b"<document/>")
        zf.writestr("word/vbaProject.bin", b"VBA_MACRO_PAYLOAD")
    return buf.getvalue()


# -------------------------------------------------------------------------
# 1. FILE VALIDATOR UNIT TESTS
# -------------------------------------------------------------------------

def test_file_validator_filename_sanitization():
    assert sanitize_filename("../../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\boot.ini") == "boot.ini"
    assert sanitize_filename("<script>alert(1)</script>.pdf") == "script_.pdf"
    assert sanitize_filename("safe_loan_doc.pdf") == "safe_loan_doc.pdf"


def test_file_validator_metadata_checks():
    # Valid
    ext = validate_file_metadata("test.pdf", "application/pdf", 1024)
    assert ext == "pdf"

    # Oversized
    with pytest.raises(FileValidationError, match="exceeds maximum permitted limit"):
        validate_file_metadata("huge.pdf", "application/pdf", 11 * 1024 * 1024)

    # Disallowed extension
    with pytest.raises(FileValidationError, match="Unsupported file extension"):
        validate_file_metadata("malware.exe", "application/octet-stream", 1024)

    # Disallowed MIME
    with pytest.raises(FileValidationError, match="Unsupported MIME type"):
        validate_file_metadata("test.pdf", "application/x-msdownload", 1024)


def test_file_validator_signature_and_structure_checks():
    # Empty
    with pytest.raises(FileValidationError, match="empty"):
        validate_magic_bytes_and_structure(b"", "pdf")

    # Invalid PDF
    with pytest.raises(FileValidationError, match="Invalid PDF signature"):
        validate_magic_bytes_and_structure(b"NOT_A_PDF_STREAM", "pdf")

    # Invalid DOCX magic bytes
    with pytest.raises(FileValidationError, match="Invalid DOCX file signature"):
        validate_magic_bytes_and_structure(b"NOT_A_ZIP_HEADER", "docx")

    # Macro-enabled rejection
    macro_bytes = _create_macro_enabled_docx()
    with pytest.raises(FileValidationError, match="Macro-enabled Office documents are prohibited"):
        validate_magic_bytes_and_structure(macro_bytes, "docx")

    # Zip bomb rejection
    bomb_bytes = _create_test_zip_bomb()
    with pytest.raises(FileValidationError, match="Decompression bomb detected"):
        validate_magic_bytes_and_structure(bomb_bytes, "docx")

    # Text format binary control chars rejection
    with pytest.raises(FileValidationError, match="Binary control character"):
        validate_magic_bytes_and_structure(b"Some clean text\x00with null byte", "txt")


# -------------------------------------------------------------------------
# 2. BUSINESS FIELD RECOGNIZER TESTS
# -------------------------------------------------------------------------

def test_business_field_recognizer_contextual_matching():
    recognizer = BusinessFieldRecognizer()

    sample_text = (
        "Customer application details.\n"
        "Loan Amount: ₹15,00,000 sanctioned for applicant.\n"
        "Applicant Annual Income is Rs. 8,50,000 per annum.\n"
        "Born in year 2026 with 5 family members."
    )

    entities = recognizer.detect(sample_text)
    types = [e.entity_type for e in entities]

    assert "LOAN_AMOUNT" in types
    assert "ANNUAL_INCOME" in types

    # Verify that arbitrary numbers (year 2026, count 5) are NOT classified as financial fields
    for e in entities:
        assert "2026" not in e.text
        assert "5" != e.text.strip()


def test_business_field_recognizer_table_header_inheritance():
    recognizer = BusinessFieldRecognizer()

    table_data = [
        {
            "headers": ["Applicant", "Loan Amount", "Annual Income"],
            "rows": [["Ramesh Kumar", "₹25,00,000", "₹12,00,000"]],
        }
    ]

    text = "Ramesh Kumar | ₹25,00,000 | ₹12,00,000"
    entities = recognizer.detect(text, tables=table_data)
    types = {e.entity_type for e in entities}

    assert "LOAN_AMOUNT" in types
    assert "ANNUAL_INCOME" in types


# -------------------------------------------------------------------------
# 3. END-TO-END DOCUMENT PROCESSING API TESTS
# -------------------------------------------------------------------------

def test_document_processing_api_lifecycle_and_tenant_isolation():
    with TestClient(app) as client:
        auth_svc = get_auth_service()
        access_svc = get_access_service()
        import uuid
        uid = uuid.uuid4().hex[:8]

        # Provision an admin user to approve requests
        admin_user = auth_svc.provision_admin(f"admin_{uid}@acme.in", "AdminPass123#")

        # 1. Provision enterprise A (APPROVED with LOAN_PROCESSING permissions)
        ent_a = auth_svc.register_enterprise(f"ent_a_{uid}@acme.in", "Password123#A")
        auth_svc.set_account_status(ent_a.user_id, "APPROVED")

        # Grant LOAN_PROCESSING permissions for PAN and LOAN_AMOUNT to Enterprise A
        req_a = access_svc.create_access_request(
            enterprise_id=ent_a.user_id,
            purpose="LOAN_PROCESSING",
            requested_entities=["PAN", "LOAN_AMOUNT"],
            requested_actions={"PAN": "TOKENIZE", "LOAN_AMOUNT": "ALLOW"},
            justification="Loan processing verification",
        )
        access_svc.approve_request(req_a.request_id, admin_user_id=admin_user.user_id)

        # 2. Provision enterprise B (APPROVED)
        ent_b = auth_svc.register_enterprise(f"ent_b_{uid}@acme.in", "Password123#B")
        auth_svc.set_account_status(ent_b.user_id, "APPROVED")

        # Login tokens
        login_a = client.post("/api/auth/login", json={"email": f"ent_a_{uid}@acme.in", "password": "Password123#A"})
        token_a = login_a.json()["access_token"]
        headers_a = {"Authorization": f"Bearer {token_a}"}

        login_b = client.post("/api/auth/login", json={"email": f"ent_b_{uid}@acme.in", "password": "Password123#B"})
        token_b = login_b.json()["access_token"]
        headers_b = {"Authorization": f"Bearer {token_b}"}

        # -----------------------------------------------------------------
        # TEST ALL 6 FORMATS
        # -----------------------------------------------------------------

        # Format 1: TXT upload
        txt_content = (
            "Applicant details for verification.\n"
            "Customer PAN is ABCDE1234F.\n"
            "Loan Amount: ₹10,00,000.\n"
            "Email: applicant@gmail.com\n"
        ).encode("utf-8")

        res_txt = client.post(
            "/api/documents/upload",
            headers=headers_a,
            data={"purpose": "LOAN_PROCESSING"},
            files={"file": ("application.txt", txt_content, "text/plain")},
        )
        assert res_txt.status_code == 201
        doc_txt = res_txt.json()
        assert doc_txt["success"] is True
        assert doc_txt["file_format"] == "TXT"
        doc_a_id = doc_txt["document_id"]

        # Format 2: CSV upload
        csv_content = (
            "Name,PAN,Loan Amount\n"
            "Priya Sharma,ABCDE1234F,₹15,00,000\n"
        ).encode("utf-8")
        res_csv = client.post(
            "/api/documents/upload",
            headers=headers_a,
            data={"purpose": "LOAN_PROCESSING"},
            files={"file": ("loans.csv", csv_content, "text/csv")},
        )
        assert res_csv.status_code == 201
        assert res_csv.json()["file_format"] == "CSV"

        # Format 3: JSON upload
        json_content = json.dumps([
            {"Applicant": "Vikram Singh", "PAN": "ABCDE1234F", "Loan Amount": "₹5,00,000"}
        ]).encode("utf-8")
        res_json = client.post(
            "/api/documents/upload",
            headers=headers_a,
            data={"purpose": "LOAN_PROCESSING"},
            files={"file": ("data.json", json_content, "application/json")},
        )
        assert res_json.status_code == 201
        assert res_json.json()["file_format"] == "JSON"

        # Format 4: DOCX upload
        docx_bytes = _create_test_docx_bytes(
            paragraphs=["Loan evaluation for applicant Vikram.", "Customer PAN is ABCDE1234F."],
            table_rows=[["Field", "Value"], ["Loan Amount", "₹12,00,000"]],
        )
        res_docx = client.post(
            "/api/documents/upload",
            headers=headers_a,
            data={"purpose": "LOAN_PROCESSING"},
            files={"file": ("record.docx", docx_bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
        )
        assert res_docx.status_code == 201
        assert res_docx.json()["file_format"] == "DOCX"

        # Format 5: XLSX upload
        xlsx_bytes = _create_test_xlsx_bytes(
            sheet_name="LoanBook",
            rows=[["Customer", "PAN", "Loan Amount"], ["Sunita", "ABCDE1234F", "₹18,00,000"]],
        )
        res_xlsx = client.post(
            "/api/documents/upload",
            headers=headers_a,
            data={"purpose": "LOAN_PROCESSING"},
            files={"file": ("portfolio.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
        )
        assert res_xlsx.status_code == 201
        assert res_xlsx.json()["file_format"] == "XLSX"

        # Format 6: PDF upload
        pdf_bytes = _create_test_pdf_bytes("Blank PDF file for format verification")
        res_pdf = client.post(
            "/api/documents/upload",
            headers=headers_a,
            data={"purpose": "LOAN_PROCESSING"},
            files={"file": ("statement.pdf", pdf_bytes, "application/pdf")},
        )
        assert res_pdf.status_code == 201
        assert res_pdf.json()["file_format"] == "PDF"

        # -----------------------------------------------------------------
        # TEST EXTRACTION & ENTITY ENDPOINTS WITH OUTPUT SECURITY
        # -----------------------------------------------------------------

        # GET extraction
        ext_resp = client.get(f"/api/documents/{doc_a_id}/extraction", headers=headers_a)
        assert ext_resp.status_code == 200
        ext_data = ext_resp.json()
        assert ext_data["success"] is True
        # Verify raw PII (like ABCDE1234F) is masked in preview
        assert "ABCDE1234F" not in ext_data["sanitized_preview"]

        # GET entities
        ent_resp = client.get(f"/api/documents/{doc_a_id}/entities", headers=headers_a)
        assert ent_resp.status_code == 200
        ent_data = ent_resp.json()
        assert ent_data["success"] is True
        for entity in ent_data["entities"]:
            # Confirm raw PII text is not leaked; masked preview is provided
            assert entity["masked_preview"] is not None

        # -----------------------------------------------------------------
        # TEST TENANT ISOLATION
        # -----------------------------------------------------------------

        # Enterprise B attempts to access Enterprise A's document -> 404 Not Found
        iso_status = client.get(f"/api/documents/{doc_a_id}/status", headers=headers_b)
        assert iso_status.status_code == 404

        iso_ext = client.get(f"/api/documents/{doc_a_id}/extraction", headers=headers_b)
        assert iso_ext.status_code == 404

        iso_ent = client.get(f"/api/documents/{doc_a_id}/entities", headers=headers_b)
        assert iso_ent.status_code == 404

        # Enterprise B document list is empty or does not contain Enterprise A's doc
        list_b = client.get("/api/documents", headers=headers_b).json()
        assert not any(d["document_id"] == doc_a_id for d in list_b["documents"])

        # -----------------------------------------------------------------
        # TEST SECURITY GUARDS
        # -----------------------------------------------------------------

        # Missing JWT
        no_jwt = client.get(f"/api/documents/{doc_a_id}/status")
        assert no_jwt.status_code == 401

        # Pending account forbidden
        pending_user = auth_svc.register_enterprise(f"pending_{uid}@acme.in", "Password123#P")
        login_pending = client.post("/api/auth/login", json={"email": f"pending_{uid}@acme.in", "password": "Password123#P"})
        token_pending = login_pending.json()["access_token"]
        res_pending = client.get("/api/documents", headers={"Authorization": f"Bearer {token_pending}"})
        assert res_pending.status_code == 403

        # Malicious extension upload rejected
        bad_ext = client.post(
            "/api/documents/upload",
            headers=headers_a,
            files={"file": ("payload.sh", b"echo evil", "application/x-sh")},
        )
        assert bad_ext.status_code == 400
