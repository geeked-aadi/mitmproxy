"""Request and response schemas for PII detection and health endpoints."""

from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from config import settings


class DetectRequest(BaseModel):
    """Input payload for POST /api/detect."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "text": "My name is Rahul Sharma. My PAN is ABCDE1234F."
            }
        }
    )

    text: str = Field(..., description="Document or prompt text to scan locally for PII.")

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


class DetectedEntity(BaseModel):
    """Single detected PII entity with exact character offsets."""

    entity_type: str = Field(..., description="Normalized canonical entity type (e.g., PERSON, ADDRESS, PAN).")
    text: str = Field(..., description="Exact substring matched in the original input.")
    value: Optional[str] = Field(
        default=None,
        description="Matched entity value (mirrors 'text' for Milestone 2 compatibility).",
    )
    start: int = Field(..., ge=0, description="Start character offset in the original input.")
    end: int = Field(..., gt=0, description="End character offset (exclusive) in the original input.")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Detection confidence score (0.0 to 1.0).")
    source: str = Field(default="Presidio", description="Detection engine source ('Presidio' or 'GLiNER').")
    validation_note: Optional[str] = Field(
        default=None,
        description="Format/structural note (format matching is not government identity verification).",
    )

    @model_validator(mode="after")
    def sync_value_and_text(self) -> "DetectedEntity":
        if self.value is None:
            self.value = self.text
        return self


class DetectResponse(BaseModel):
    """Structured response returned by POST /api/detect."""

    success: bool = Field(default=True, description="Whether detection completed successfully.")
    total_entities: int = Field(..., ge=0, description="Total number of detected PII entities.")
    entities: List[DetectedEntity] = Field(default_factory=list, description="List of detected entities.")
    detection_engines: Dict[str, str] = Field(
        default_factory=lambda: {"presidio": "active", "gliner": "inactive"},
        description="Active status of each local detection engine.",
    )


class HealthResponse(BaseModel):
    """Health and readiness status for FastAPI, Presidio, spaCy, and GLiNER."""

    status: str = Field(..., description="Overall service health ('healthy', 'degraded', or 'unhealthy').")
    fastapi_status: str = Field(default="running", description="FastAPI application status.")
    presidio_initialized: bool = Field(..., description="Whether Presidio AnalyzerEngine is initialized.")
    nlp_engine_status: str = Field(..., description="Status of the local spaCy NLP engine.")
    nlp_model: str = Field(..., description="Configured spaCy model name.")
    recognizer_registration_status: str = Field(..., description="Status of custom and standard recognizer registration.")
    registered_entities: List[str] = Field(
        default_factory=list,
        description="Supported canonical entity types registered in Presidio.",
    )
    registered_indian_recognizers: List[str] = Field(
        default_factory=list,
        description="Registered custom Indian recognizer names.",
    )
    gliner_initialized: bool = Field(default=False, description="Whether local GLiNER NER engine is initialized.")
    gliner_status: str = Field(default="unavailable", description="Status of the local GLiNER engine.")
    gliner_model: str = Field(..., description="Configured GLiNER model identifier.")
    overall_detection_status: str = Field(
        default="unhealthy",
        description="Combined Presidio + GLiNER detection system readiness.",
    )


class RootResponse(BaseModel):
    """Project metadata returned by GET /."""

    project: str
    milestone: str
    version: str
    status: str
    docs_url: str
