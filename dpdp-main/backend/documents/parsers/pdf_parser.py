"""PDF document parser using pypdf and pdfplumber with table preservation."""

import io
import logging
from typing import Any, Dict, List

import pdfplumber
from pypdf import PdfReader

from documents.parsers.base_parser import BaseDocumentParser, ExtractedDocument

logger = logging.getLogger("privacy_gateway.documents.pdf")


class PDFParser(BaseDocumentParser):
    """Extracts text and tabular content while maintaining page boundaries."""

    def parse(self, file_bytes: bytes, filename: str) -> ExtractedDocument:
        stream = io.BytesIO(file_bytes)
        text_parts: List[str] = []
        structured_tables: List[Dict[str, Any]] = []
        total_pages = 0

        # Primary extraction using pdfplumber for table & text extraction
        try:
            with pdfplumber.open(stream) as pdf:
                total_pages = len(pdf.pages)
                table_idx = 0

                for page_num, page in enumerate(pdf.pages, start=1):
                    text_parts.append(f"--- Page {page_num} ---")

                    # Extract page tables
                    raw_tables = page.extract_tables() or []
                    for tbl in raw_tables:
                        if not tbl:
                            continue
                        # Clean table cells
                        clean_rows = [
                            [str(cell or "").strip() for cell in row]
                            for row in tbl
                            if any(str(c or "").strip() for c in row)
                        ]
                        if not clean_rows:
                            continue

                        headers = clean_rows[0]
                        data_rows = clean_rows[1:] if len(clean_rows) > 1 else []

                        structured_tables.append({
                            "table_index": table_idx,
                            "sheet_or_page": f"Page {page_num}",
                            "headers": headers,
                            "rows": data_rows,
                        })
                        table_idx += 1

                        # Represent table in text stream for contextual NER
                        table_str = "\n" + " | ".join(headers) + "\n"
                        table_str += " | ".join(["---"] * len(headers)) + "\n"
                        for r in data_rows:
                            table_str += " | ".join(r) + "\n"
                        text_parts.append(table_str)

                    # Extract regular page text
                    page_text = page.extract_text(layout=False) or ""
                    if page_text.strip():
                        text_parts.append(page_text.strip())

        except Exception as exc:
            logger.warning("pdfplumber encountered error, falling back to pypdf: %s", exc)
            # Fallback to pure pypdf reader
            stream.seek(0)
            reader = PdfReader(stream)
            total_pages = len(reader.pages)
            text_parts = []
            for page_num, page in enumerate(reader.pages, start=1):
                text_parts.append(f"--- Page {page_num} ---")
                extracted = page.extract_text() or ""
                if extracted.strip():
                    text_parts.append(extracted.strip())

        full_text = "\n\n".join(text_parts).strip()
        return ExtractedDocument(
            extracted_text=full_text,
            page_count=max(total_pages, 1),
            tables=structured_tables,
            character_count=len(full_text),
            metadata={"format": "PDF", "total_tables": len(structured_tables)},
        )
