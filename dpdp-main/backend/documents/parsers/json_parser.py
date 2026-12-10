"""JSON document parser preserving key/value structures and tabular arrays."""

import json
import logging
from typing import Any, Dict, List

from documents.parsers.base_parser import BaseDocumentParser, ExtractedDocument

logger = logging.getLogger("privacy_gateway.documents.json")


class JSONParser(BaseDocumentParser):
    """Parses JSON payloads into structured key-value lines and tabular records."""

    def parse(self, file_bytes: bytes, filename: str) -> ExtractedDocument:
        try:
            text_content = file_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text_content = file_bytes.decode("latin-1")

        data = json.loads(text_content)

        text_lines: List[str] = []
        structured_tables: List[Dict[str, Any]] = []

        # If data is an array of dictionaries with consistent keys, extract as table
        if isinstance(data, list) and len(data) > 0 and all(isinstance(item, dict) for item in data):
            all_keys = list(dict.fromkeys(k for item in data for k in item.keys()))
            table_rows: List[List[str]] = []
            for item in data:
                table_rows.append([str(item.get(k, "")).strip() for k in all_keys])

            structured_tables.append({
                "table_index": 0,
                "sheet_or_page": "JSON Array",
                "headers": all_keys,
                "rows": table_rows,
            })

            # Format table as Markdown
            text_lines.append(" | ".join(all_keys))
            text_lines.append(" | ".join(["---"] * len(all_keys)))
            for row in table_rows:
                text_lines.append(" | ".join(row))

        else:
            # Flatten dictionary or nested structures
            self._flatten_to_lines(data, prefix="", lines=text_lines)

        full_text = "\n".join(text_lines).strip()
        return ExtractedDocument(
            extracted_text=full_text,
            page_count=1,
            tables=structured_tables,
            character_count=len(full_text),
            metadata={"format": "JSON", "type": type(data).__name__},
        )

    def _flatten_to_lines(self, data: Any, prefix: str, lines: List[str]) -> None:
        """Recursively formats dicts and lists into human-readable key: value lines."""
        if isinstance(data, dict):
            for k, v in data.items():
                curr_key = f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v, (dict, list)):
                    self._flatten_to_lines(v, prefix=curr_key, lines=lines)
                else:
                    lines.append(f"{curr_key}: {v}")
        elif isinstance(data, list):
            for idx, item in enumerate(data):
                curr_key = f"{prefix}[{idx}]"
                if isinstance(item, (dict, list)):
                    self._flatten_to_lines(item, prefix=curr_key, lines=lines)
                else:
                    lines.append(f"{curr_key}: {item}")
        else:
            lines.append(f"{prefix}: {data}" if prefix else str(data))
