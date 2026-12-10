"""Pydantic schemas for Enterprise Access Requests, Permissions, and Admin Approvals."""

from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from policy.policy_models import PolicyAction, PolicyPurpose

SUPPORTED_PII_ENTITIES = frozenset({
    "PERSON",
    "AADHAAR",
    "PAN",
    "GSTIN",
    "VOTER_ID",
    "PASSPORT",
    "ADDRESS",
    "LOCATION",
    "EMAIL",
    "PHONE",
    "CREDIT_CARD",
    "IBAN",
    "IP_ADDRESS",
    "URL",
})

BUSINESS_FIELD_ENTITIES = frozenset({
    "LOAN_AMOUNT",
    "ANNUAL_INCOME",
})

SUPPORTED_ACCESS_ENTITIES = SUPPORTED_PII_ENTITIES | BUSINESS_FIELD_ENTITIES


class AccessRequestCreate(BaseModel):
    """Enterprise access request submission payload (enterprise_id is derived from JWT)."""

    model_config = ConfigDict(extra="forbid")

    purpose: PolicyPurpose = Field(..., description="Processing purpose for requested permissions.")
    requested_entities: List[str] = Field(
        ...,
        min_length=1,
        description="List of PII or business-field entity types requested.",
    )
    requested_actions: Dict[str, PolicyAction] = Field(
        ...,
        min_length=1,
        description="Requested PolicyAction per entity type.",
    )
    justification: str = Field(
        ...,
        min_length=5,
        max_length=2000,
        description="Business justification for requested access.",
    )

    @field_validator("requested_entities")
    @classmethod
    def validate_entities(cls, values: List[str]) -> List[str]:
        normalized: List[str] = []
        seen = set()
        for raw in values:
            etype = raw.strip().upper()
            if etype not in SUPPORTED_ACCESS_ENTITIES:
                raise ValueError(
                    f"Unsupported entity type '{raw}'. Allowed: {', '.join(sorted(SUPPORTED_ACCESS_ENTITIES))}"
                )
            if etype not in seen:
                seen.add(etype)
                normalized.append(etype)
        return normalized

    @field_validator("requested_actions")
    @classmethod
    def normalize_actions(cls, values: Dict[str, PolicyAction]) -> Dict[str, PolicyAction]:
        normalized: Dict[str, PolicyAction] = {}
        for raw_key, action in values.items():
            etype = raw_key.strip().upper()
            if etype not in SUPPORTED_ACCESS_ENTITIES:
                raise ValueError(
                    f"Unsupported entity type '{raw_key}' in requested_actions."
                )
            normalized[etype] = action
        return normalized

    @field_validator("justification")
    @classmethod
    def validate_justification(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("Justification must be at least 5 non-whitespace characters.")
        return cleaned

    @model_validator(mode="after")
    def validate_entities_match_actions(self) -> "AccessRequestCreate":
        entity_set = set(self.requested_entities)
        action_set = set(self.requested_actions.keys())
        if entity_set != action_set:
            raise ValueError(
                "requested_actions keys must match requested_entities exactly."
            )
        return self


class AccessRequestResponse(BaseModel):
    """Sanitized access request record."""

    request_id: str
    enterprise_id: str
    purpose: str
    requested_entities: List[str]
    requested_actions: Dict[str, str]
    justification: str
    status: str
    reviewed_by: Optional[str] = None
    review_notes: Optional[str] = None
    reviewed_at: Optional[str] = None
    created_at: str


class AccessRequestListResponse(BaseModel):
    """List of access requests."""

    success: bool = True
    total: int
    requests: List[AccessRequestResponse]


class EnterprisePermissionResponse(BaseModel):
    """Active or revoked enterprise-scoped permission record."""

    permission_id: str
    enterprise_id: str
    purpose: str
    entity_type: str
    permitted_action: str
    granted_by: str
    granted_at: str
    permission_status: str
    source_request_id: Optional[str] = None


class ApproveAccessRequestBody(BaseModel):
    """Admin approval payload allowing selective or full entity/action approval."""

    model_config = ConfigDict(extra="forbid")

    approved_actions: Optional[Dict[str, PolicyAction]] = Field(
        default=None,
        description="Optional subset/override of entity->action pairs to approve. Defaults to requested_actions.",
    )
    review_notes: Optional[str] = Field(default=None, max_length=1000)

    @field_validator("approved_actions")
    @classmethod
    def normalize_approved_actions(
        cls, values: Optional[Dict[str, PolicyAction]]
    ) -> Optional[Dict[str, PolicyAction]]:
        if values is None:
            return None
        if not values:
            raise ValueError("approved_actions cannot be empty when provided.")
        normalized: Dict[str, PolicyAction] = {}
        for raw_key, action in values.items():
            etype = raw_key.strip().upper()
            if etype not in SUPPORTED_ACCESS_ENTITIES:
                raise ValueError(f"Unsupported entity type '{raw_key}' in approved_actions.")
            normalized[etype] = action
        return normalized


class RejectAccessRequestBody(BaseModel):
    """Admin rejection payload with mandatory reason."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=3, max_length=1000, description="Rejection reason.")

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Rejection reason must be at least 3 non-whitespace characters.")
        return cleaned


class ApprovalDecisionResponse(BaseModel):
    """Response returned after admin approves or rejects an access request."""

    success: bool = True
    access_request: AccessRequestResponse
    granted_permissions: List[EnterprisePermissionResponse] = Field(default_factory=list)


class AdminEnterpriseSummary(BaseModel):
    """Admin view of a registered enterprise account (zero secrets/password hashes)."""

    user_id: str
    email: str
    role: str
    account_status: str
    created_at: str
    active_permission_count: int = 0


class AdminEnterpriseListResponse(BaseModel):
    """Paginated/full list of registered enterprises for admin review."""

    success: bool = True
    total: int
    enterprises: List[AdminEnterpriseSummary]
