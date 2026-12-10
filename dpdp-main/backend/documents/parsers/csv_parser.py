"""CSV document parser using standard library csv module."""

import csv
import io
import logging
from typing import Any, Dict, List

from documents.parsers.base_parser import BaseDocumentParser, ExtractedDocument

logger = logging.getLogger("privacy_gateway.documents.csv")


class CSVParser(BaseDocumentParser):
    """Extracts rows and headers while preserving column alignments."""

    def parse(self, file_bytes: bytes, filename: str) -> ExtractedDocument:
        # Decode UTF-8 with fallback
        try:
            text_content = file_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text_content = file_bytes.decode("latin-1")

        stream = io.StringIO(text_content)

        # Detect dialect if possible
        try:
            sample = text_content[:2048]
            dialect = csv.Sniffer().sniff(sample)
        except Exception:
            dialect = csv.excel

        stream.seek(0)
        reader = csv.reader(stream, dialect=dialect)

        all_rows: List[List[str]] = []
        for row in reader:
            cleaned = [col.strip() for col in row]
            if any(cleaned):
                all_rows.append(cleaned)

        if not all_rows:
            return ExtractedDocument(
                extracted_text="",
                page_count=1,
                tables=[],
                character_count=0,
                metadata={"format": "CSV"},
            )

        headers = all_rows[0]
        data_rows = all_rows[1:] if len(all_rows) > 1 else []

        structured_tables: List[Dict[str, Any]] = [
            {
                "table_index": 0,
                "sheet_or_page": "CSV Data",
                "headers": headers,
                "rows": data_rows,
            }
        ]

        # Markdown table representation
        table_lines = [" | ".join(headers)]
        table_lines.append(" | ".join(["---"] * len(headers)))
        for row in data_rows:
            table_lines.append(" | ".join(row))

        full_text = "\n".join(table_lines)
        return ExtractedDocument(
            extracted_text=full_text,
            page_count=1,
            tables=structured_tables,
            character_count=len(full_text),
            metadata={"format": "CSV", "total_rows": len(all_rows), "total_columns": len(headers)},
        )
