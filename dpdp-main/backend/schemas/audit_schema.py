"""Pydantic schemas for sanitized SQLite audit API responses (Milestones 7 & 8)."""

from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class AuditRecordResponse(BaseModel):
    """Sanitized audit record returned by GET /api/audit endpoints (zero PII/secrets)."""

    audit_id: str
    request_id: str
    timestamp: str
    provider: str
    model: str
    sanitized_prompt: str
    llm_status: str
    reinsertion_status: str
    restored_entity_count: int = Field(..., ge=0)
    privacy_status: str
    processing_latency_ms: float = Field(..., ge=0.0)
    policy_version: str = "2026.11.1"
    policy_purpose: str = "GENERAL"
    policy_decision: str = "TOKENIZE"
    policy_actions: Dict[str, str] = Field(default_factory=dict)
    enterprise_id: Optional[str] = None


class AuditListResponse(BaseModel):
    """Paginated list of sanitized audit records returned by GET /api/audit."""

    success: bool = True
    total_records: int = Field(..., ge=0)
    limit: int = Field(..., ge=1)
    offset: int = Field(..., ge=0)
    records: List[AuditRecordResponse] = Field(default_factory=list)
