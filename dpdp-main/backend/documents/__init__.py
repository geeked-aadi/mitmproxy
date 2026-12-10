"""Document processing package for MineArena Privacy Gateway (M10)."""

from documents.document_router import (
    document_router,
    get_document_service,
    get_processing_service,
    set_document_service,
    set_processing_service,
)
from documents.document_service import DocumentService
from documents.processing_service import DocumentProcessingService

__all__ = [
    "DocumentService",
    "DocumentProcessingService",
    "document_router",
    "get_document_service",
    "get_processing_service",
    "set_document_service",
    "set_processing_service",
]
