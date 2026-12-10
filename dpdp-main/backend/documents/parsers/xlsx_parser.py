"""XLSX document parser using openpyxl in safe read-only mode."""

import io
import logging
from typing import Any, Dict, List

import openpyxl

from documents.parsers.base_parser import BaseDocumentParser, ExtractedDocument

logger = logging.getLogger("privacy_gateway.documents.xlsx")


class XLSXParser(BaseDocumentParser):
    """Extracts worksheets, headers, and grid relationships from Excel files."""

    def parse(self, file_bytes: bytes, filename: str) -> ExtractedDocument:
        stream = io.BytesIO(file_bytes)
        wb = openpyxl.load_workbook(stream, read_only=True, data_only=True)

        text_parts: List[str] = []
        structured_tables: List[Dict[str, Any]] = []

        try:
            for table_idx, sheet_name in enumerate(wb.sheetnames):
                sheet = wb[sheet_name]
                sheet_rows: List[List[str]] = []

                for row in sheet.iter_rows(values_only=True):
                    # Convert None to empty string and trim
                    cleaned = [str(cell).strip() if cell is not None else "" for cell in row]
                    if any(cleaned):
                        sheet_rows.append(cleaned)

                if not sheet_rows:
                    continue

                text_parts.append(f"=== Sheet: {sheet_name} ===")
                headers = sheet_rows[0]
                data_rows = sheet_rows[1:] if len(sheet_rows) > 1 else []

                structured_tables.append({
                    "table_index": table_idx,
                    "sheet_or_page": sheet_name,
                    "headers": headers,
                    "rows": data_rows,
                })

                # Format sheet table as Markdown in text stream
                table_lines = [" | ".join(headers)]
                table_lines.append(" | ".join(["---"] * len(headers)))
                for r in data_rows:
                    table_lines.append(" | ".join(r))
                text_parts.append("\n".join(table_lines))

        finally:
            wb.close()

        full_text = "\n\n".join(text_parts).strip()
        return ExtractedDocument(
            extracted_text=full_text,
            page_count=len(structured_tables) or 1,
            tables=structured_tables,
            character_count=len(full_text),
            metadata={"format": "XLSX", "sheets": wb.sheetnames, "total_tables": len(structured_tables)},
        )
