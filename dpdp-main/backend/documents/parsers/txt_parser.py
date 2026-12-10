"""Plain text document parser preserving paragraph and line structures."""

import logging
from documents.parsers.base_parser import BaseDocumentParser, ExtractedDocument

logger = logging.getLogger("privacy_gateway.documents.txt")


class TXTParser(BaseDocumentParser):
    """Extracts raw text content while normalizing whitespace and paragraph breaks."""

    def parse(self, file_bytes: bytes, filename: str) -> ExtractedDocument:
        try:
            text_content = file_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text_content = file_bytes.decode("latin-1")

        # Normalize line breaks
        normalized = text_content.replace("\r\n", "\n").replace("\r", "\n").strip()

        return ExtractedDocument(
            extracted_text=normalized,
            page_count=1,
            tables=[],
            character_count=len(normalized),
            metadata={"format": "TXT"},
        )
