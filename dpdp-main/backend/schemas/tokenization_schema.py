"""Pydantic request and response schemas for POST /api/tokenize."""

from typing import Dict

from pydantic import BaseModel, ConfigDict, Field, field_validator

from config import settings
from policy.policy_models import PolicyPurpose


class TokenizeRequest(BaseModel):
    """Input payload for POST /api/tokenize."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "text": "My name is Rahul Sharma. My PAN is ABCDE1234F.",
                "purpose": "GENERAL",
            }
        }
    )

    text: str = Field(..., description="Input text to detect and replace PII with typed placeholders.")
    purpose: PolicyPurpose = Field(
        default=PolicyPurpose.GENERAL,
        description="Processing purpose for Privacy Policy Engine evaluation.",
    )

    @field_validator("text")
    @classmethod
    def validate_text_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Input 'text' must not be empty or whitespace-only.")
        if len(value) > settings.max_input_length:
            raise ValueError(
                f"Input 'text' exceeds maximum allowed length of {settings.max_input_length} characters."
            )
        return value


class TokenizeResponse(BaseModel):
    """Sanitized response returned by POST /api/tokenize (never exposes mappings or secrets)."""

    success: bool = Field(default=True, description="Whether tokenization completed successfully.")
    request_id: str = Field(..., description="Unique request identifier for isolated encrypted mapping.")
    sanitized_text: str = Field(..., description="Text with detected PII replaced by typed placeholders.")
    total_entities: int = Field(..., ge=0, description="Total number of tokenized/masked PII entities.")
    entity_counts: Dict[str, int] = Field(
        default_factory=dict,
        description="Per-entity-type counts of transformed PII.",
    )
    tokenization_status: str = Field(
        default="completed",
        description="Status of tokenization and leakage validation.",
    )
    policy_version: str = Field(default="2026.11.1", description="Applied privacy policy version.")
    policy_purpose: str = Field(default="GENERAL", description="Evaluated processing purpose.")
    policy_decision: str = Field(default="TOKENIZE", description="Overall policy decision.")
    policy_actions: Dict[str, str] = Field(
        default_factory=dict,
        description="Per-entity-type policy actions applied.",
    )
