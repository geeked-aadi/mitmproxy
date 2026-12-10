"""Pydantic schemas for the DPDP Privacy Layer Gateway HTTP API."""

from __future__ import annotations

from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

MaskMode = Literal["MASK", "TOKENIZE"]
DPDPOutcome = Literal[
    "HELD_PENDING_CONSENT",
    "MASKED_AND_SENT",
    "MASKED_BLOCKED_BY_PI",
    "CANCELLED",
    "SUPERSEDED",
    "CLEAN_ALLOWED",
    "CLEAN_BLOCKED_BY_PI",
    "PASSTHROUGH_DISABLED",
    "ERROR",
]


class DPDPDetectedEntitySummary(BaseModel):
    """Safe entity summary returned by /dpdp/scan (never exposes raw PII)."""

    entity_type: str
    masked_preview: str
    start: int = 0
    end: int = 0
    confidence: float = 1.0
    source: str = "dpdp"
    line: Optional[int] = None
    location: Optional[str] = None


class DPDPScanRequest(BaseModel):
    request_id: str
    client_ip: str = "0.0.0.0"
    host: str = ""
    site: str = "api"
    text: str = ""
    mask_mode: Optional[MaskMode] = None


class DPDPScanResponse(BaseModel):
    request_id: str
    dpdp_enabled: bool = True
    has_pii: bool = False
    total_entities: int = 0
    entity_counts: Dict[str, int] = Field(default_factory=dict)
    entities: List[DPDPDetectedEntitySummary] = Field(default_factory=list)
    masked_text: str = ""
    mask_mode: MaskMode = "MASK"
    reason: str = ""
    latency_ms: float = 0.0


class DPDPMaskRequest(BaseModel):
    request_id: str
    client_ip: str = "0.0.0.0"
    host: str = ""
    site: str = "api"
    text: str
    mask_mode: Optional[MaskMode] = None


class DPDPMaskResponse(BaseModel):
    request_id: str
    masked_text: str
    total_entities: int = 0
    entity_counts: Dict[str, int] = Field(default_factory=dict)
    mask_mode: MaskMode = "MASK"
    reason: str = ""
    leakage_validated: bool = True
    latency_ms: float = 0.0


class DPDPConfigState(BaseModel):
    dpdp_enabled: bool = True
    dpdp_mask_mode: MaskMode = "MASK"
    updated_at: Optional[str] = None
    source: str = "default"


class DPDPConfigUpdate(BaseModel):
    dpdp_enabled: Optional[bool] = None
    dpdp_mask_mode: Optional[MaskMode] = None


class DPDPEventPayload(BaseModel):
    request_id: str
    ts: Optional[str] = None
    client_ip: str
    user: Optional[str] = None
    host: str
    site: str
    kind: Literal["prompt", "file"]
    file_name: Optional[str] = None
    entity_counts: Dict[str, int] = Field(default_factory=dict)
    findings: List[DPDPDetectedEntitySummary] = Field(default_factory=list)
    masked_text: Optional[str] = None
    synthetic_text: Optional[str] = None
    reason: str = ""
    outcome: DPDPOutcome
    mask_mode: MaskMode = "MASK"
    stage: str = "dpdp_scan"
    parent_request_id: Optional[str] = None
    pi_request_id: Optional[str] = None
    pi_verdict: Optional[str] = None
    pi_reason: Optional[str] = None
    latency_ms: float = 0.0
