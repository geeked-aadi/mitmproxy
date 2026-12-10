"""Pydantic models and dataclasses for DPDP-ready Privacy Policy evaluation."""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

from pydantic import BaseModel, Field, field_validator


class PolicyAction(str, Enum):
    """Supported per-entity policy actions."""

    ALLOW = "ALLOW"
    MASK = "MASK"
    TOKENIZE = "TOKENIZE"
    BLOCK = "BLOCK"


class PolicyPurpose(str, Enum):
    """Supported baseline processing purposes (maintained for backward compatibility)."""

    GENERAL = "GENERAL"
    KYC = "KYC"
    LOAN_PROCESSING = "LOAN_PROCESSING"
    CUSTOMER_SUPPORT = "CUSTOMER_SUPPORT"
    INSURANCE = "INSURANCE"


class PurposePolicy(BaseModel):
    """Policy rules and mapping TTL for a single processing purpose."""

    mapping_ttl_seconds: int = Field(default=900, gt=0, description="Fernet vault TTL for this purpose.")
    rules: Dict[str, PolicyAction] = Field(
        default_factory=dict,
        description="Mapping from canonical entity_type to PolicyAction.",
    )

    @field_validator("rules")
    @classmethod
    def normalize_entity_keys(cls, value: Dict[str, PolicyAction]) -> Dict[str, PolicyAction]:
        return {k.strip().upper(): v for k, v in value.items()}


class PolicyConfig(BaseModel):
    """Top-level versioned privacy policy configuration supporting dynamic purposes."""

    policy_version: str = Field(..., min_length=1)
    default_action: PolicyAction = Field(default=PolicyAction.BLOCK)
    default_ttl_seconds: int = Field(default=900, gt=0)
    purposes: Dict[str, PurposePolicy] = Field(..., min_length=1)

    @field_validator("purposes", mode="before")
    @classmethod
    def normalize_purposes(cls, value: Dict[Any, Any]) -> Dict[str, Any]:
        """Normalize both Enum and string keys to canonical uppercase string format."""
        normalized: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = k.value if isinstance(k, Enum) else str(k).strip().upper()
            normalized[key_str] = v
        return normalized


class DynamicPurposeCreateRequest(BaseModel):
    """Admin request to register a new processing purpose."""

    purpose_code: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Z0-9_]+$")
    display_name: str = Field(..., min_length=2, max_length=128)
    description: str = Field(default="", max_length=500)
    mapping_ttl_seconds: int = Field(default=900, gt=0, le=86400)
    rules: Dict[str, PolicyAction] = Field(default_factory=dict)
    change_summary: str = Field(default="Created processing purpose", min_length=3, max_length=255)


class DynamicPurposeUpdateRequest(BaseModel):
    """Admin request to update an existing processing purpose."""

    display_name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    description: Optional[str] = Field(default=None, max_length=500)
    mapping_ttl_seconds: Optional[int] = Field(default=None, gt=0, le=86400)
    rules: Optional[Dict[str, PolicyAction]] = None
    is_active: Optional[bool] = None
    change_summary: str = Field(default="Updated processing purpose", min_length=3, max_length=255)


class CustomEntityCreateRequest(BaseModel):
    """Admin request to register a custom entity recognizer."""

    entity_type: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Z0-9_]+$")
    display_name: Optional[str] = Field(default=None, max_length=128)
    category: str = Field(default="IDENTIFIER", min_length=2, max_length=64)
    description: Optional[str] = Field(default=None, max_length=255)
    detection_method: str = Field(..., pattern=r"^(REGEX|GLINER_LABEL|CONTEXTUAL|EXISTING_PRESIDIO_RECOGNIZER)$")
    pattern_regex: Optional[str] = Field(default=None, max_length=250)
    context_keywords: Optional[List[str]] = Field(default_factory=list)
    gliner_label: Optional[str] = Field(default=None, max_length=64)
    confidence_score: float = Field(default=0.85, ge=0.1, le=1.0)
    change_summary: str = Field(default="Registered custom entity", min_length=3, max_length=255)


class CustomEntityUpdateRequest(BaseModel):
    """Admin request to update an existing custom entity."""

    display_name: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    pattern_regex: Optional[str] = None
    context_keywords: Optional[List[str]] = None
    gliner_label: Optional[str] = None
    confidence_score: Optional[float] = None
    is_active: Optional[bool] = None
    change_summary: str = Field(default="Updated custom entity", min_length=3, max_length=255)


class PurposeSummaryResponse(BaseModel):
    """Summary of a purpose for enterprise and admin consumers."""

    purpose_code: str
    display_name: str
    description: str
    mapping_ttl_seconds: int
    is_active: bool
    rule_count: int
    rules: Dict[str, str] = Field(default_factory=dict)
    updated_at: str


class CustomEntityResponse(BaseModel):
    """Summary of a custom entity definition."""

    entity_type: str
    display_name: Optional[str] = None
    category: str
    description: Optional[str] = None
    detection_method: str
    pattern_regex: Optional[str]
    context_keywords: List[str]
    gliner_label: Optional[str]
    confidence_score: float
    is_active: bool
    created_at: str
    updated_at: str


class PolicyVersionHistoryResponse(BaseModel):
    """Version snapshot record for policy change auditing."""

    version_id: str
    version_tag: str
    change_summary: str
    created_by: str
    created_at: str


class RollbackRequest(BaseModel):
    """Payload for rolling back to a previous policy configuration snapshot."""

    version_id: Optional[str] = None
    target_version_id: Optional[str] = None
    change_summary: Optional[str] = None


class PrivacyConfigOverviewResponse(BaseModel):
    """Full admin configuration response."""

    active_version: str
    purposes: List[PurposeSummaryResponse]
    custom_entities: List[CustomEntityResponse]
    entities: Optional[List[CustomEntityResponse]] = None
    standard_entities: List[str]
    total_purposes: int
    total_custom_entities: int
    total_entities: Optional[int] = None


@dataclass(frozen=True)
class PolicyEvaluationResult:
    """Outcome of evaluating detected entities against a purpose policy."""

    policy_version: str
    policy_purpose: str
    policy_decision: str
    policy_actions: Dict[str, str]
    entity_action_by_index: Tuple[str, ...]
    blocked: bool
    blocked_entity_types: Tuple[str, ...]
    mapping_ttl_seconds: int
    raw_pii_allowed_entities: Tuple[str, ...]
