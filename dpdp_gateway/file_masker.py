"""Format-preserving PII masking for uploaded documents and images."""

from __future__ import annotations

import csv
import io
import json
import logging
import os
from typing import Any, Dict, Tuple

from dpdp_gateway.engine import DPDPEngine
from dpdp_gateway.schemas import MaskMode

logger = logging.getLogger("dpdp_gateway.file_masker")


def _replacement_for(entity_type: str, mask_mode: MaskMode, counters: Dict[str, int], cache: Dict[Tuple[str, str], str], raw_val: str) -> str:
    if mask_mode == "TOKENIZE":
        key = (entity_type, " ".join(raw_val.split()).casefold())
        if key not in cache:
            counters[entity_type] = counters.get(entity_type, 0) + 1
            cache[key] = f"<{entity_type}_{counters[entity_type]}>"
        return cache[key]
    return f"[MASKED_{entity_type}]"


def _mask_string(
    text: str,
    engine: DPDPEngine,
    mask_mode: MaskMode,
    counts: Dict[str, int],
) -> str:
    if not text or not text.strip():
        return text
    entities = engine.detect(text)
    if not entities:
        return text
    res = engine.mask(text, entities, mask_mode=mask_mode)
    for k, v in res.entity_counts.items():
        counts[k] = counts.get(k, 0) + v
    return res.sanitized_text


def _mask_json_node(
    node: Any,
    engine: DPDPEngine,
    mask_mode: MaskMode,
    counts: Dict[str, int],
) -> Any:
    if isinstance(node, str):
        return _mask_string(node, engine, mask_mode, counts)
    if isinstance(node, list):
        return [_mask_json_node(item, engine, mask_mode, counts) for item in node]
    if isinstance(node, dict):
        return {k: _mask_json_node(v, engine, mask_mode, counts) for k, v in node.items()}
    return node


def _mask_docx(raw_bytes: bytes, engine: DPDPEngine, mask_mode: MaskMode) -> Tuple[bytes, Dict[str, int], str]:
    import docx

    doc = docx.Document(io.BytesIO(raw_bytes))
    counts: Dict[str, int] = {}
    preview_parts: list[str] = []

    for para in doc.paragraphs:
        if para.text and para.text.strip():
            masked = _mask_string(para.text, engine, mask_mode, counts)
            if masked != para.text:
                para.text = masked
            preview_parts.append(masked)

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                if cell.text and cell.text.strip():
                    masked = _mask_string(cell.text, engine, mask_mode, counts)
                    if masked != cell.text:
                        cell.text = masked
                    preview_parts.append(masked)

    for section in doc.sections:
        for hf in (section.header, section.footer):
            for para in hf.paragraphs:
                if para.text and para.text.strip():
                    masked = _mask_string(para.text, engine, mask_mode, counts)
                    if masked != para.text:
                        para.text = masked

    out = io.BytesIO()
    doc.save(out)
    return out.getvalue(), counts, "\n".join(preview_parts)[:8000]


def _mask_xlsx(raw_bytes: bytes, engine: DPDPEngine, mask_mode: MaskMode) -> Tuple[bytes, Dict[str, int], str]:
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(raw_bytes))
    counts: Dict[str, int] = {}
    preview_parts: list[str] = []
    try:
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            for row in ws.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str) and cell.value.strip():
                        masked = _mask_string(cell.value, engine, mask_mode, counts)
                        if masked != cell.value:
                            cell.value = masked
                        preview_parts.append(masked)
        out = io.BytesIO()
        wb.save(out)
        return out.getvalue(), counts, "\n".join(preview_parts)[:8000]
    finally:
        wb.close()


def _mask_csv(raw_bytes: bytes, engine: DPDPEngine, mask_mode: MaskMode) -> Tuple[bytes, Dict[str, int], str]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1", errors="replace")

    reader = csv.reader(io.StringIO(text))
    out_buf = io.StringIO()
    writer = csv.writer(out_buf, lineterminator="\n")
    counts: Dict[str, int] = {}
    preview_parts: list[str] = []

    for row in reader:
        new_row = [_mask_string(col, engine, mask_mode, counts) for col in row]
        writer.writerow(new_row)
        preview_parts.append(" | ".join(new_row))

    return out_buf.getvalue().encode("utf-8"), counts, "\n".join(preview_parts)[:8000]


def _render_sanitized_pdf_reportlab(masked_text: str) -> bytes:
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 48
    c.setFont("Helvetica", 10)
    for line in (masked_text or "").splitlines():
        while len(line) > 95:
            chunk, line = line[:95], line[95:]
            if y < 48:
                c.showPage()
                c.setFont("Helvetica", 10)
                y = height - 48
            c.drawString(48, y, chunk)
            y -= 14
        if y < 48:
            c.showPage()
            c.setFont("Helvetica", 10)
            y = height - 48
        c.drawString(48, y, line)
        y -= 14
    c.save()
    return buf.getvalue()


def _mask_pdf(raw_bytes: bytes, engine: DPDPEngine, mask_mode: MaskMode) -> Tuple[bytes, Dict[str, int], str]:
    import fitz  # pymupdf

    doc = fitz.open(stream=raw_bytes, filetype="pdf")
    counts: Dict[str, int] = {}
    counters: Dict[str, int] = {}
    token_cache: Dict[Tuple[str, str], str] = {}
    protected_values: list[str] = []
    preview_parts: list[str] = []

    try:
        for page in doc:
            page_text = page.get_text("text") or ""
            if not page_text.strip():
                continue
            entities = engine.detect(page_text)
            if not entities:
                preview_parts.append(page_text)
                continue

            res = engine.mask(page_text, entities, mask_mode=mask_mode)
            preview_parts.append(res.sanitized_text)
            for k, v in res.entity_counts.items():
                counts[k] = counts.get(k, 0) + v

            for ent in entities:
                raw_val = ent.text.strip()
                if not raw_val:
                    continue
                protected_values.append(raw_val)
                label = _replacement_for(ent.entity_type, mask_mode, counters, token_cache, raw_val)
                rects = page.search_for(raw_val)
                for rect in rects:
                    page.add_redact_annot(
                        rect,
                        text=label,
                        fill=(0.92, 0.92, 0.92),
                        text_color=(0.1, 0.1, 0.1),
                        fontsize=8,
                    )
            page.apply_redactions()

        redacted_bytes = doc.tobytes(garbage=4, deflate=True)
    finally:
        doc.close()

    # Verify zero raw PII remains in PDF text stream; fallback to sanitized PDF if wrapped text survived
    if protected_values:
        verify_doc = fitz.open(stream=redacted_bytes, filetype="pdf")
        try:
            verify_text = "\n".join((p.get_text("text") or "") for p in verify_doc)
        finally:
            verify_doc.close()
        if any(val in verify_text for val in protected_values if len(val) >= 4):
            logger.info("PDF redaction fallback triggered to guarantee zero raw PII leakage")
            full_masked = "\n\n".join(preview_parts)
            redacted_bytes = _render_sanitized_pdf_reportlab(full_masked)

    return redacted_bytes, counts, "\n\n".join(preview_parts)[:8000]


def _mask_image(raw_bytes: bytes, ext: str, engine: DPDPEngine, mask_mode: MaskMode) -> Tuple[bytes, Dict[str, int], str]:
    import cv2
    import numpy as np
    import pytesseract

    arr = np.frombuffer(raw_bytes, np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return raw_bytes, {}, ""

    data = pytesseract.image_to_data(img, output_type=pytesseract.Output.DICT)
    words = data.get("text", [])
    tokens: list[tuple[int, int, str, int, int, int, int]] = []
    parts: list[str] = []
    cursor = 0
    for idx, word in enumerate(words):
        w_text = (word or "").strip()
        if not w_text:
            continue
        if parts:
            parts.append(" ")
            cursor += 1
        start = cursor
        parts.append(w_text)
        cursor += len(w_text)
        tokens.append(
            (
                start,
                cursor,
                w_text,
                int(data["left"][idx]),
                int(data["top"][idx]),
                int(data["width"][idx]),
                int(data["height"][idx]),
            )
        )

    full_text = "".join(parts)
    if not full_text.strip():
        return raw_bytes, {}, ""

    entities = engine.detect(full_text)
    if not entities:
        return raw_bytes, {}, full_text

    res = engine.mask(full_text, entities, mask_mode=mask_mode)
    for ent in entities:
        for t_start, t_end, _, x, y, w, h in tokens:
            if t_start < ent.end and ent.start < t_end:
                cv2.rectangle(img, (x, y), (x + w, y + h), (0, 0, 0), thickness=-1)

    encode_ext = f".{ext}" if ext in {"png", "jpg", "jpeg", "webp"} else ".png"
    ok, buf = cv2.imencode(encode_ext, img)
    if not ok:
        return raw_bytes, res.entity_counts, res.sanitized_text
    return bytes(buf.tobytes()), res.entity_counts, res.sanitized_text


def mask_file_bytes(
    filename: str,
    mime: str,
    raw_bytes: bytes,
    engine: DPDPEngine,
    *,
    mask_mode: MaskMode = "MASK",
) -> Tuple[bytes, int, Dict[str, int], str]:
    """Mask PII inside uploaded document bytes while preserving format.

    Returns ``(masked_bytes, total_entities, entity_counts, masked_text_preview)``.
    """
    ext = os.path.splitext(filename or "")[1].lower().lstrip(".")
    if not ext and mime:
        m = mime.lower()
        if "pdf" in m:
            ext = "pdf"
        elif "wordprocessingml" in m:
            ext = "docx"
        elif "spreadsheetml" in m:
            ext = "xlsx"
        elif "csv" in m:
            ext = "csv"
        elif "json" in m:
            ext = "json"
        elif "image/" in m:
            ext = m.split("/", 1)[1].split(";")[0].strip()

    if ext == "pdf":
        masked_bytes, counts, preview = _mask_pdf(raw_bytes, engine, mask_mode)
        return masked_bytes, sum(counts.values()), counts, preview

    if ext == "docx":
        masked_bytes, counts, preview = _mask_docx(raw_bytes, engine, mask_mode)
        return masked_bytes, sum(counts.values()), counts, preview

    if ext == "xlsx":
        masked_bytes, counts, preview = _mask_xlsx(raw_bytes, engine, mask_mode)
        return masked_bytes, sum(counts.values()), counts, preview

    if ext == "csv":
        masked_bytes, counts, preview = _mask_csv(raw_bytes, engine, mask_mode)
        return masked_bytes, sum(counts.values()), counts, preview

    if ext == "json":
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text = raw_bytes.decode("latin-1", errors="replace")
        obj = json.loads(text)
        counts: Dict[str, int] = {}
        masked_obj = _mask_json_node(obj, engine, mask_mode, counts)
        masked_str = json.dumps(masked_obj, ensure_ascii=False, indent=2)
        return masked_str.encode("utf-8"), sum(counts.values()), counts, masked_str[:8000]

    if ext in {"png", "jpg", "jpeg", "webp"}:
        try:
            masked_bytes, counts, preview = _mask_image(raw_bytes, ext, engine, mask_mode)
            return masked_bytes, sum(counts.values()), counts, preview
        except Exception as exc:
            logger.warning("Image masking failed (%s); returning original image", exc)
            return raw_bytes, 0, {}, ""

    # Plain text / markdown / code / generic text
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1", errors="replace")
    entities = engine.detect(text)
    if not entities:
        return raw_bytes, 0, {}, text[:8000]
    res = engine.mask(text, entities, mask_mode=mask_mode)
    return res.sanitized_text.encode("utf-8"), res.total_entities, res.entity_counts, res.sanitized_text[:8000]
