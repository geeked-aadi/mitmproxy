"""DOCX document parser preserving paragraphs and tables."""

import io
import logging
from typing import Any, Dict, List

import docx

from documents.parsers.base_parser import BaseDocumentParser, ExtractedDocument

logger = logging.getLogger("privacy_gateway.documents.docx")


class DOCXParser(BaseDocumentParser):
    """Extracts paragraphs and tables from Microsoft Word (.docx) files."""

    def parse(self, file_bytes: bytes, filename: str) -> ExtractedDocument:
        stream = io.BytesIO(file_bytes)
        doc = docx.Document(stream)

        text_parts: List[str] = []
        structured_tables: List[Dict[str, Any]] = []

        # Extract regular paragraphs
        for para in doc.paragraphs:
            text = para.text.strip()
            if text:
                text_parts.append(text)

        # Extract tables
        for table_idx, table in enumerate(doc.tables):
            table_rows: List[List[str]] = []
            for row in table.rows:
                cell_texts = [cell.text.strip() for cell in row.cells]
                if any(cell_texts):
                    table_rows.append(cell_texts)

            if not table_rows:
                continue

            headers = table_rows[0]
            data_rows = table_rows[1:] if len(table_rows) > 1 else []

            structured_tables.append({
                "table_index": table_idx,
                "sheet_or_page": f"Table {table_idx + 1}",
                "headers": headers,
                "rows": data_rows,
            })

            # Format table as Markdown in text stream
            table_lines = ["\n" + " | ".join(headers)]
            table_lines.append(" | ".join(["---"] * len(headers)))
            for row in data_rows:
                table_lines.append(" | ".join(row))
            text_parts.append("\n".join(table_lines) + "\n")

        full_text = "\n\n".join(text_parts).strip()
        return ExtractedDocument(
            extracted_text=full_text,
            page_count=1,
            tables=structured_tables,
            character_count=len(full_text),
            metadata={"format": "DOCX", "total_tables": len(structured_tables)},
        )
