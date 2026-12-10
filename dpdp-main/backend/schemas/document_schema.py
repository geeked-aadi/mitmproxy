"""Pydantic schemas for M10 Document Upload, Extraction, and Detection."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class DocumentUploadResponse(BaseModel):
    """Response returned upon document upload, extraction, and detection."""

    success: bool = True
    document_id: str
    original_filename: str
    file_format: str
    file_size_bytes: int
    status: str
    purpose: str
    total_pages: int = 1
    total_characters: int = 0
    total_entities_detected: int = 0
    policy_decision: str
    blocked_entity_types: List[str] = Field(default_factory=list)
    created_at: str


class TableStructure(BaseModel):
    """Structured representation of extracted tabular data."""

    table_index: int
    sheet_or_page: str
    headers: List[str] = Field(default_factory=list)
    rows: List[List[str]] = Field(default_factory=list)


class DocumentExtractionResponse(BaseModel):
    """Sanitized document extraction metadata, preview, and tabular structures."""

    success: bool = True
    document_id: str
    file_format: str
    page_count: int
    table_count: int
    sanitized_preview: str
    tables: List[TableStructure] = Field(default_factory=list)


class DetectedDocumentEntity(BaseModel):
    """Detected entity with safe masked preview (raw PII values are never exposed)."""

    entity_type: str
    start: int
    end: int
    confidence: float
    source: str
    policy_action: str
    masked_preview: str


class DocumentEntityResponse(BaseModel):
    """List of detected entities and policy outcomes for a document."""

    success: bool = True
    document_id: str
    purpose: str
    policy_decision: str
    total_entities: int
    entities: List[DetectedDocumentEntity] = Field(default_factory=list)
    blocked_entity_types: List[str] = Field(default_factory=list)


class DocumentSummary(BaseModel):
    """Tenant-scoped summary record of an uploaded document."""

    document_id: str
    enterprise_id: str
    original_filename: str
    file_format: str
    file_size_bytes: int
    purpose: str
    status: str
    total_pages: int
    total_characters: int
    total_entities_detected: int
    policy_decision: str
    created_at: str


class DocumentListResponse(BaseModel):
    """Paginated list of enterprise document records."""

    success: bool = True
    total: int
    documents: List[DocumentSummary] = Field(default_factory=list)


class DocumentStatusResponse(BaseModel):
    """Processing and validation status of a document."""

    success: bool = True
    document_id: str
    status: str
    progress_percent: int
    error_message: Optional[str] = None
    created_at: str
