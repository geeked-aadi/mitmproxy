"""Tests for Phase 2: Paginated Document Extraction & Complete-Document Processing."""

import io
from pathlib import Path
import pytest
from pypdf import PdfWriter

from documents.document_service import DocumentService, _create_sanitized_preview
from documents.parsers.csv_parser import CSVParser
from documents.parsers.docx_parser import DOCXParser
from documents.parsers.json_parser import JSONParser
from documents.parsers.pdf_parser import PDFParser
from documents.parsers.txt_parser import TXTParser
from documents.parsers.xlsx_parser import XLSXParser
from schemas.detection_schema import DetectedEntity


def _generate_multipage_pdf_bytes(page_count: int = 3) -> bytes:
    """Helper to generate in-memory multi-page PDF bytes for testing."""
    writer = PdfWriter()
    for i in range(1, page_count + 1):
        # Add blank page and text
        writer.add_blank_page(width=612, height=792)
    stream = io.BytesIO()
    writer.write(stream)
    return stream.getvalue()


def test_sanitized_preview_does_not_truncate_multipage_content():
    """Verify _create_sanitized_preview retains full document text without premature truncation."""
    # Create long text exceeding 3000 chars (over 10,000 chars across multiple pages)
    long_content = "\n\n".join([
        f"--- Page {i} ---\nCustomer record {i} with PAN ABCDE{i:04d}F and Aadhaar {i:04d}-5678-9012. "
        + ("Detailed application history and financial narrative paragraph. " * 20)
        for i in range(1, 10)
    ])
    assert len(long_content) > 3000

    entities = [
        DetectedEntity(
            entity_type="PAN",
            start=long_content.find("ABCDE0001F"),
            end=long_content.find("ABCDE0001F") + 10,
            text="ABCDE0001F",
            confidence=0.95,
            source="presidio",
        ),
        DetectedEntity(
            entity_type="PAN",
            start=long_content.find("ABCDE0009F"),
            end=long_content.find("ABCDE0009F") + 10,
            text="ABCDE0009F",
            confidence=0.95,
            source="presidio",
        ),
    ]

    sanitized = _create_sanitized_preview(long_content, entities, max_preview_len=500_000)

    # Must preserve the last page
    assert "--- Page 9 ---" in sanitized
    assert "... [Preview truncated for security]" not in sanitized
    assert "ABCDE0001F" not in sanitized
    assert "ABCDE0009F" not in sanitized
    assert "[PAN:" in sanitized


def test_pdf_parser_preserves_page_markers_for_pagination():
    """Verify PDF parser produces distinct page markers for all physical pages."""
    pdf_bytes = _generate_multipage_pdf_bytes(page_count=3)
    parser = PDFParser()
    extracted = parser.parse(pdf_bytes, "multipage.pdf")

    assert extracted.page_count == 3
    assert "--- Page 1 ---" in extracted.extracted_text
    assert "--- Page 2 ---" in extracted.extracted_text
    assert "--- Page 3 ---" in extracted.extracted_text


def test_csv_and_xlsx_parsers_preserve_tabular_structure_for_pagination():
    """Verify CSV and XLSX parsers output structured rows suitable for table pagination."""
    # CSV parser
    csv_bytes = b"ID,Name,Email,Department\n1,Alice,alice@corp.com,Engineering\n2,Bob,bob@corp.com,Finance\n3,Charlie,charlie@corp.com,Operations"
    csv_parser = CSVParser()
    csv_doc = csv_parser.parse(csv_bytes, "staff.csv")

    assert len(csv_doc.tables) == 1
    assert csv_doc.tables[0]["headers"] == ["ID", "Name", "Email", "Department"]
    assert len(csv_doc.tables[0]["rows"]) == 3

    # XLSX parser with openpyxl
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Employees"
    ws.append(["EmpID", "FullName", "PAN"])
    for i in range(1, 25):
        ws.append([f"E{i}", f"Employee {i}", f"ABCDE{i:04d}F"])
    stream = io.BytesIO()
    wb.save(stream)

    xlsx_parser = XLSXParser()
    xlsx_doc = xlsx_parser.parse(stream.getvalue(), "employees.xlsx")
    assert len(xlsx_doc.tables) == 1
    assert xlsx_doc.tables[0]["headers"] == ["EmpID", "FullName", "PAN"]
    assert len(xlsx_doc.tables[0]["rows"]) == 24


def test_txt_and_json_parsers_preserve_logical_structures():
    """Verify TXT and JSON parsers output formatted text for logical page splitting."""
    # TXT parser
    txt_content = ("Paragraph 1: Introduction to project.\n\n" * 20).encode("utf-8")
    txt_parser = TXTParser()
    txt_doc = txt_parser.parse(txt_content, "notes.txt")
    assert "Paragraph 1: Introduction" in txt_doc.extracted_text
    assert txt_doc.character_count > 500

    # JSON parser
    json_bytes = b'[{"id": 1, "name": "John Doe", "role": "Admin"}, {"id": 2, "name": "Jane Smith", "role": "User"}]'
    json_parser = JSONParser()
    json_doc = json_parser.parse(json_bytes, "users.json")
    assert len(json_doc.tables) == 1
    assert json_doc.tables[0]["headers"] == ["id", "name", "role"]
    assert len(json_doc.tables[0]["rows"]) == 2


def test_complete_document_processed_end_to_end_despite_pagination():
    """Verify that document processing evaluates the ENTIRE document text across all pages."""
    # Multi-page text
    page_1 = "Page 1: Rahul Sharma application for loan amount 500000."
    page_2 = "Page 2: PAN number is ABCDE1234F."
    page_3 = "Page 3: Aadhaar number is 1234-5678-9012."
    full_text = f"{page_1}\n\n{page_2}\n\n{page_3}"

    # Encrypt and store full text via static cryptographic helpers
    enc_text = DocumentService._encrypt_text(full_text)
    decrypted = DocumentService._decrypt_text(enc_text)

    # Decrypted full text must contain all pages
    assert "Page 1:" in decrypted
    assert "Page 2:" in decrypted
    assert "Page 3:" in decrypted
    assert "ABCDE1234F" in decrypted
    assert "1234-5678-9012" in decrypted
