"""Unit & integration tests for DPDP Layer Gateway."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path

import docx
import fitz
import openpyxl
from fastapi.testclient import TestClient

from dpdp_gateway.app import DPDPRuntime, create_app


def _make_client(tmp_path: Path, *, token: str = "dpdp-tok") -> TestClient:
    rt = DPDPRuntime(
        token=token,
        load_gliner=False,
        supabase_url="",
        supabase_key="",
        events_path=str(tmp_path / "dpdp_events.jsonl"),
        settings_cache_path=str(tmp_path / "dpdp_settings.json"),
    )
    return TestClient(create_app(rt))


def test_health_ready_and_toggle(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    headers = {"X-Gateway-Token": "dpdp-tok"}

    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["presidio_ready"] is True

    r = client.get("/ready")
    assert r.status_code == 200
    assert r.json()["ready"] is True

    # Toggle OFF -> scan skips PII
    upd = client.post("/dpdp/config", headers=headers, json={"dpdp_enabled": False})
    assert upd.status_code == 200
    assert upd.json()["dpdp_enabled"] is False

    scan_off = client.post(
        "/dpdp/scan",
        headers=headers,
        json={"request_id": "r1", "text": "My PAN is ABCDE1234F"},
    )
    assert scan_off.status_code == 200
    assert scan_off.json()["dpdp_enabled"] is False
    assert scan_off.json()["has_pii"] is False

    # Toggle ON -> detects PAN
    client.post("/dpdp/config", headers=headers, json={"dpdp_enabled": True})
    scan_on = client.post(
        "/dpdp/scan",
        headers=headers,
        json={"request_id": "r2", "text": "My PAN is ABCDE1234F and email is rahul@example.com"},
    )
    assert scan_on.status_code == 200
    body = scan_on.json()
    assert body["has_pii"] is True
    assert body["entity_counts"]["PAN"] == 1
    assert body["entity_counts"]["EMAIL"] == 1
    assert "ABCDE1234F" not in body["masked_text"]
    assert "[MASKED_PAN]" in body["masked_text"]
    assert "DPDP Act policy" in body["reason"]
    assert "PAN" in body["reason"]

    # Structured /dpdp/event persistence with zero raw PII
    ev_resp = client.post(
        "/dpdp/event",
        headers=headers,
        json={
            "request_id": "dpdp-ev-1",
            "client_ip": "10.0.0.5",
            "host": "www.kimi.ai",
            "site": "api",
            "kind": "file",
            "file_name": "secret.txt",
            "entity_counts": {"PAN": 1},
            "findings": body["entities"],
            "masked_text": body["masked_text"],
            "synthetic_text": "Synthetic reply withheld",
            "reason": body["reason"],
            "outcome": "HELD_PENDING_CONSENT",
            "mask_mode": "MASK",
            "stage": "dpdp_scan",
            "parent_request_id": None,
            "pi_request_id": "pi-req-1",
            "pi_verdict": "ALLOW",
        },
    )
    assert ev_resp.status_code == 200
    events_file = tmp_path / "dpdp_events.jsonl"
    saved = json.loads(events_file.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert saved["reason"] == body["reason"]
    assert saved["pi_request_id"] == "pi-req-1"
    assert saved["pi_verdict"] == "ALLOW"
    assert len(saved["findings"]) >= 1
    assert "ABCDE1234F" not in json.dumps(saved)


def test_mask_prompt_and_zero_leakage(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    headers = {"X-Gateway-Token": "dpdp-tok"}
    res = client.post(
        "/dpdp/mask",
        headers=headers,
        json={
            "request_id": "r-mask",
            "text": "Customer PAN ABCDE1234F, Aadhaar 2345 6789 0123, phone +91 9876543210.",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["leakage_validated"] is True
    assert "ABCDE1234F" not in data["masked_text"]
    assert "2345 6789 0123" not in data["masked_text"]
    assert "[MASKED_PAN]" in data["masked_text"]
    assert "[MASKED_AADHAAR]" in data["masked_text"]


def test_file_scan_and_format_preserving_masking(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    headers = {"X-Gateway-Token": "dpdp-tok"}

    # 1. TXT
    txt_bytes = b"Applicant PAN: ABCDE1234F\nEmail: test.user@example.org\n"
    r_txt = client.post(
        "/dpdp/mask/file",
        headers=headers,
        data={"meta": json.dumps({"request_id": "f-txt", "file_name": "info.txt"})},
        files={"data": ("info.txt", txt_bytes, "text/plain")},
    )
    assert r_txt.status_code == 200
    masked_txt = base64.b64decode(r_txt.json()["masked_b64"]).decode("utf-8")
    assert "ABCDE1234F" not in masked_txt
    assert "test.user@example.org" not in masked_txt
    assert "[MASKED_PAN]" in masked_txt

    # 2. CSV
    csv_bytes = b"name,pan,email\nUser,ABCDE1234F,alice@example.com\n"
    r_csv = client.post(
        "/dpdp/mask/file",
        headers=headers,
        data={"meta": json.dumps({"request_id": "f-csv", "file_name": "users.csv"})},
        files={"data": ("users.csv", csv_bytes, "text/csv")},
    )
    assert r_csv.status_code == 200
    masked_csv = base64.b64decode(r_csv.json()["masked_b64"]).decode("utf-8")
    assert "ABCDE1234F" not in masked_csv
    assert "alice@example.com" not in masked_csv

    # 3. DOCX
    d = docx.Document()
    d.add_paragraph("PAN number is ABCDE1234F and email is bob@example.com.")
    docx_buf = io.BytesIO()
    d.save(docx_buf)
    r_docx = client.post(
        "/dpdp/mask/file",
        headers=headers,
        data={"meta": json.dumps({"request_id": "f-docx", "file_name": "doc.docx"})},
        files={
            "data": (
                "doc.docx",
                docx_buf.getvalue(),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )
        },
    )
    assert r_docx.status_code == 200
    masked_docx = docx.Document(io.BytesIO(base64.b64decode(r_docx.json()["masked_b64"])))
    full_docx_text = "\n".join(p.text for p in masked_docx.paragraphs)
    assert "ABCDE1234F" not in full_docx_text
    assert "bob@example.com" not in full_docx_text
    assert "[MASKED_PAN]" in full_docx_text

    # 4. XLSX
    wb = openpyxl.Workbook()
    ws = wb.active
    ws["A1"] = "PAN"
    ws["B1"] = "ABCDE1234F"
    xlsx_buf = io.BytesIO()
    wb.save(xlsx_buf)
    wb.close()
    r_xlsx = client.post(
        "/dpdp/mask/file",
        headers=headers,
        data={"meta": json.dumps({"request_id": "f-xlsx", "file_name": "sheet.xlsx"})},
        files={
            "data": (
                "sheet.xlsx",
                xlsx_buf.getvalue(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
    )
    assert r_xlsx.status_code == 200
    wb2 = openpyxl.load_workbook(io.BytesIO(base64.b64decode(r_xlsx.json()["masked_b64"])))
    assert wb2.active["B1"].value == "[MASKED_PAN]"
    wb2.close()

    # 5. PDF (true PyMuPDF redaction)
    pdf_doc = fitz.open()
    page = pdf_doc.new_page()
    page.insert_text((72, 72), "Confidential PAN: ABCDE1234F\nEmail: ceo@example.com")
    pdf_bytes = pdf_doc.tobytes()
    pdf_doc.close()

    r_pdf = client.post(
        "/dpdp/mask/file",
        headers=headers,
        data={"meta": json.dumps({"request_id": "f-pdf", "file_name": "secret.pdf"})},
        files={"data": ("secret.pdf", pdf_bytes, "application/pdf")},
    )
    assert r_pdf.status_code == 200
    verify_pdf = fitz.open(stream=base64.b64decode(r_pdf.json()["masked_b64"]), filetype="pdf")
    verify_text = "\n".join(p.get_text("text") for p in verify_pdf)
    verify_pdf.close()
    assert "ABCDE1234F" not in verify_text
    assert "ceo@example.com" not in verify_text


def test_false_positive_filtering_rejects_code_and_generic_nouns(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    headers = {"X-Gateway-Token": "dpdp-tok"}

    # Code / logging.getLogger / version numbers / compact random 12-digit timestamp / non-PII prose
    clean_samples = [
        "import logging\nlog = logging.getLogger(__name__)\n",
        "My kitchen is small and my bedroom is fairly warm in summer. Version v1.2.3.4 on 2026-12-06.",
        "Reference ID B2024123 and timestamp 176504123456 in section 4.2.",
    ]
    for idx, sample in enumerate(clean_samples):
        res = client.post(
            "/dpdp/scan",
            headers=headers,
            json={"request_id": f"fp-{idx}", "text": sample},
        )
        assert res.status_code == 200
        assert res.json()["has_pii"] is False, f"Unexpected PII for sample {idx}: {res.json()}"
