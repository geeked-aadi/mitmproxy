"""Base document parser interface for M10 extraction."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class ExtractedDocument:
    """Standardized result of document parsing."""

    extracted_text: str
    page_count: int = 1
    tables: List[Dict[str, Any]] = field(default_factory=list)
    character_count: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.character_count:
            self.character_count = len(self.extracted_text)


class BaseDocumentParser(ABC):
    """Abstract base class for format-specific document extractors."""

    @abstractmethod
    def parse(self, file_bytes: bytes, filename: str) -> ExtractedDocument:
        """Extract text and tabular structures from the file bytes."""
        raise NotImplementedError
