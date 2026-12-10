"""Pydantic schemas for M11 Intelligent Privacy Processing and LLM Segregation."""

from typing import Any, Dict, List, Literal, Optional, Union
from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator


class DocumentProcessRequest(BaseModel):
    """Input payload to initiate intelligent document analysis via LLM."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "purpose": "LOAN_PROCESSING",
                "provider": "gemini",
                "model": "gemini-3.8-flash",
            }
        }
    )

    purpose: str = Field(
        default="GENERAL",
        description="Policy purpose (e.g. LOAN_PROCESSING, KYC, GENERAL).",
    )
    provider: str = Field(
        default="gemini",
        description="Explicit LLM provider ('gemini' or 'ollama'). No automatic fallback.",
    )
    model: Optional[str] = Field(
        default=None,
        description="Specific model name to invoke (e.g. 'qwen2.5:1.5b' for Ollama, 'gemini-3.8-flash' for Gemini).",
    )

    @field_validator("provider")
    @classmethod
    def validate_provider(cls, value: str) -> str:
        clean = (value or "").strip().lower()
        if clean not in {"gemini", "ollama"}:
            raise ValueError("Provider must be explicitly 'gemini' or 'ollama'.")
        return clean


class LLMModelListResponse(BaseModel):
    """List of available models for a given provider with connectivity status."""

    provider: str
    available: bool
    models: List[str] = Field(default_factory=list)
    default_model: str
    error: Optional[str] = None


class PageAnalysisItem(BaseModel):
    """Page-level document slice with detected entities, privacy outcomes, and findings."""

    model_config = ConfigDict(extra="ignore")

    page_number: int
    total_pages: int = 1
    page_title: str = "Page 1"
    extracted_text: str = ""
    detected_entities: List[Union[str, Dict[str, Any]]] = Field(default_factory=list)
    tokenized_entities: List[Dict[str, Any]] = Field(default_factory=list)
    masked_entities: List[Dict[str, Any]] = Field(default_factory=list)
    permitted_values: List[Union[str, Dict[str, Any]]] = Field(default_factory=list)
    business_metrics: Dict[str, Any] = Field(default_factory=dict)
    important_findings: List[str] = Field(default_factory=list)
    page_observations: List[str] = Field(default_factory=list)

    @computed_field
    @property
    def extracted_text_preview(self) -> str:
        return self.extracted_text

    @computed_field
    @property
    def tokenized_values(self) -> List[str]:
        return [
            t.get("token") or t.get("entity_type", "")
            for t in self.tokenized_entities
            if isinstance(t, dict)
        ]

    @computed_field
    @property
    def masked_values(self) -> List[str]:
        return [
            m.get("mask") or m.get("entity_type", "")
            for m in self.masked_entities
            if isinstance(m, dict)
        ]

    @computed_field
    @property
    def page_findings(self) -> List[str]:
        if self.important_findings:
            return self.important_findings
        return self.page_observations


class EntityEvaluationMetric(BaseModel):
    """Per-entity precision, recall, and F1 performance metrics."""

    entity_type: str
    precision: float
    recall: float
    f1_score: float
    support: int
    true_positives: int
    false_positives: int
    false_negatives: int


class DetectionEvaluationReport(BaseModel):
    """Comprehensive evaluation metrics for Presidio, GLiNER, and contextual recognizers."""

    available: bool = True
    message: Optional[str] = None
    evaluation_date: Optional[str] = None
    sample_count: int = 0
    dataset_name: Optional[str] = None
    overall_accuracy: float = 0.0
    overall_precision: float = 0.0
    overall_recall: float = 0.0
    overall_f1: float = 0.0
    entity_metrics: List[EntityEvaluationMetric] = Field(default_factory=list)
    confusion_matrix: Dict[str, Dict[str, int]] = Field(default_factory=dict)
    evaluated_components: List[str] = Field(default_factory=list)
    overall_metrics: Optional[Dict[str, float]] = None

    @model_validator(mode="after")
    def populate_overall_metrics(self) -> "DetectionEvaluationReport":
        if self.overall_metrics is None:
            acc_val = self.overall_accuracy / 100.0 if self.overall_accuracy > 1.0 else self.overall_accuracy
            prec_val = self.overall_precision / 100.0 if self.overall_precision > 1.0 else self.overall_precision
            rec_val = self.overall_recall / 100.0 if self.overall_recall > 1.0 else self.overall_recall
            f1_val = self.overall_f1 / 100.0 if self.overall_f1 > 1.0 else self.overall_f1
            self.overall_metrics = {
                "accuracy": round(acc_val, 4),
                "precision": round(prec_val, 4),
                "recall": round(rec_val, 4),
                "f1_score": round(f1_val, 4),
            }
        return self


import re

class BusinessInformation(BaseModel):
    """Extracted non-PII and permitted business metrics."""

    applicant_reference: str = Field(
        default="<ANONYMIZED_APPLICANT>",
        description="Tokenized applicant identifier (e.g. <PERSON_1>).",
    )
    loan_amount_requested: Optional[float] = Field(
        default=None, ge=0, description="Requested principal amount."
    )
    annual_income_stated: Optional[float] = Field(
        default=None, ge=0, description="Stated or calculated annual income."
    )
    debt_to_income_ratio: Optional[float] = Field(
        default=None, ge=0, description="Debt-to-income leverage ratio."
    )
    employment_details: Optional[str] = Field(
        default="Not available in the document", description="Stated employer, business, or occupation."
    )
    relevant_financial_info: Optional[str] = Field(
        default="Not available in the document", description="Stated assets, accounts, or bank statements."
    )
    additional_extracted_attributes: Dict[str, Any] = Field(
        default_factory=dict, description="Additional verified commercial attributes."
    )

    @field_validator("employment_details", "relevant_financial_info", mode="before")
    @classmethod
    def default_if_none(cls, v: Any) -> str:
        if v is None or v == "" or v == "None" or v == "null":
            return "Not available in the document"
        return str(v)

    @field_validator("loan_amount_requested", "annual_income_stated", "debt_to_income_ratio", mode="before")
    @classmethod
    def parse_numeric_or_none(cls, v: Any) -> Optional[float]:
        if v is None or v == "" or v == "N/A" or v == "None" or v == "null":
            return None
        if isinstance(v, (int, float)):
            return float(v)
        if isinstance(v, str):
            cleaned = re.sub(r"[^\d.-]", "", v.strip())
            if not cleaned or cleaned == "-" or cleaned == ".":
                return None
            try:
                val = float(cleaned)
                return val if val >= 0 else None
            except ValueError:
                return None
        return None


class RiskIndicator(BaseModel):
    """Categorized risk evaluation item."""

    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = Field(
        default="MEDIUM", description="Risk severity level."
    )
    category: str = Field(..., description="Risk category identifier.")
    description: str = Field(..., description="Detailed analytical description of the risk.")

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, v: Any) -> str:
        if not v or not isinstance(v, str):
            return "MEDIUM"
        upper = v.strip().upper()
        if upper in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            return upper
        if "CRIT" in upper:
            return "CRITICAL"
        if "HIGH" in upper:
            return "HIGH"
        if "LOW" in upper:
            return "LOW"
        return "MEDIUM"


class StructuredDocumentAnalysis(BaseModel):
    """Strictly segregated, validated schema emitted by the LLM."""

    analysis_summary: str = Field(
        ..., min_length=5, description="Executive narrative summary of findings."
    )
    executive_summary: Optional[str] = Field(
        default=None, description="Overview narrative summary of document."
    )
    business_information: BusinessInformation = Field(
        default_factory=BusinessInformation,
        description="Extracted financial figures and applicant references.",
    )
    financial_observations: List[str] = Field(
        default_factory=list, description="Observations regarding credit, solvency, or cash flows."
    )
    financial_analysis_summary: Optional[str] = Field(
        default=None, description="Detailed income-to-loan relationship analysis."
    )
    affordability_notes: Optional[str] = Field(
        default=None, description="Affordability observations and cash flow assessment."
    )
    risk_indicators: List[RiskIndicator] = Field(
        default_factory=list, description="Categorized risk indicators."
    )
    key_findings: List[str] = Field(
        default_factory=list, description="Key positive and negative findings and verification items."
    )
    recommendations: List[str] = Field(
        default_factory=list, description="Actionable underwriting or compliance steps."
    )
    processing_status: Literal[
        "COMPLETED",
        "FAILED_SECURITY_VALIDATION",
        "FAILED_SCHEMA_VALIDATION",
        "POLICY_BLOCKED",
        "FAILED",
    ] = Field(default="COMPLETED", description="Analysis execution state.")

    @model_validator(mode="before")
    @classmethod
    def sanitize_raw_dict(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data

        # 1. Sanitize analysis_summary
        summary_val = data.get("analysis_summary")
        if isinstance(summary_val, dict):
            data["analysis_summary"] = (
                summary_val.get("details")
                or summary_val.get("summary")
                or summary_val.get("overview")
                or str(summary_val)
            )
        elif not summary_val or not isinstance(summary_val, str) or len(str(summary_val).strip()) < 5:
            for alt in ["executive_summary", "summary", "overview", "document_summary", "description", "document_context"]:
                alt_val = data.get(alt)
                if isinstance(alt_val, dict):
                    data["analysis_summary"] = alt_val.get("details") or alt_val.get("summary") or str(alt_val)
                    break
                elif alt_val and isinstance(alt_val, str) and len(alt_val.strip()) >= 5:
                    data["analysis_summary"] = alt_val.strip()
                    break
            if not data.get("analysis_summary") or len(str(data.get("analysis_summary")).strip()) < 5:
                data["analysis_summary"] = "Analytical document assessment completed successfully."

        # 2. Sanitize list fields: financial_observations, key_findings, recommendations
        for list_field in ["financial_observations", "key_findings", "recommendations"]:
            val = data.get(list_field)
            if isinstance(val, dict):
                items = []
                for k, v in val.items():
                    if isinstance(v, list):
                        items.extend(str(x) for x in v)
                    else:
                        items.append(f"{k}: {v}")
                data[list_field] = items if items else [str(val)]
            elif isinstance(val, str):
                data[list_field] = [val]
            elif val is None or not isinstance(val, list):
                data[list_field] = []

        # 3. Sanitize business_information
        binfo = data.get("business_information")
        if isinstance(binfo, BaseModel):
            binfo = binfo.model_dump()
            data["business_information"] = binfo
        elif not isinstance(binfo, dict):
            data["business_information"] = {}
            binfo = data["business_information"]

        if "details" in binfo and "relevant_financial_info" not in binfo:
            binfo["relevant_financial_info"] = str(binfo["details"])
        if "applicant_reference" not in binfo:
            binfo["applicant_reference"] = "<ANONYMIZED_APPLICANT>"

        # 4. Sanitize risk_indicators
        risks = data.get("risk_indicators")
        if isinstance(risks, dict):
            risk_list = []
            for k, v in risks.items():
                if isinstance(v, dict):
                    risk_list.append({
                        "severity": v.get("severity", "MEDIUM"),
                        "category": str(k).upper(),
                        "description": str(v.get("description") or v.get("details") or v),
                    })
                else:
                    risk_list.append({"severity": "MEDIUM", "category": str(k).upper(), "description": str(v)})
            data["risk_indicators"] = risk_list
        elif isinstance(risks, str):
            data["risk_indicators"] = [{"severity": "MEDIUM", "category": "GENERAL", "description": risks}]
        elif not isinstance(risks, list):
            data["risk_indicators"] = []

        return data

    @model_validator(mode="after")
    def populate_defaults(self) -> "StructuredDocumentAnalysis":
        if not self.executive_summary and self.analysis_summary:
            self.executive_summary = self.analysis_summary
        return self


class TrustScoreBreakdown(BaseModel):
    """Objective validation gates composing the composite trust score."""

    detection_confidence: Optional[float] = Field(
        default=None,
        description="Mean confidence of detected entities; None (N/A) when 0 entities detected.",
    )
    policy_compliance: float = Field(
        ..., ge=0.0, le=100.0, description="Adherence to global and enterprise privacy policies."
    )
    sanitization_integrity: float = Field(
        ..., ge=0.0, le=100.0, description="Cleanliness and offset safety of token/mask substitution."
    )
    leakage_validation: float = Field(
        ..., ge=0.0, le=100.0, description="Pre-dispatch and post-generation multi-layer leakage tests."
    )
    schema_validity: float = Field(
        ..., ge=0.0, le=100.0, description="Conformance to structured segregation schema."
    )
    extraction_completeness: float = Field(
        ..., ge=0.0, le=100.0, description="Ratio of successfully extracted document pages."
    )


class TrustScoreResponse(BaseModel):
    """Composite explainable trust score metadata."""

    overall_score: float = Field(..., ge=0.0, le=100.0, description="Score on 0.0 - 100.0 scale.")
    rating: Literal["CRITICAL_FAIL", "LOW_TRUST", "MEDIUM_TRUST", "HIGH_TRUST", "VERIFIED_TRUST"] = Field(
        ..., description="Human-readable trust classification."
    )
    breakdown: TrustScoreBreakdown = Field(..., description="Factor-by-factor breakdown.")
    explanation: str = Field(..., description="Explanatory narrative detailing scoring factors.")


class DiagnosticFailureInfo(BaseModel):
    """Structured diagnostic failure information for analysis troubleshooting."""

    error_code: str = Field(..., description="Actionable machine-readable error code.")
    stage: str = Field(..., description="Pipeline stage where processing was aborted.")
    pipeline_stage: Optional[str] = Field(default=None, description="Frontend alias for pipeline stage.")
    message: str = Field(..., description="Clear human-readable description of the error.")
    detail: Optional[str] = Field(default=None, description="Frontend alias for error detail.")
    reason: Optional[str] = Field(default=None, description="Frontend alias for error summary reason.")
    recommended_action: str = Field(..., description="Actionable recommendation to resolve the failure.")
    remediation: Optional[str] = Field(default=None, description="Frontend alias for remediation steps.")
    timestamp: Optional[str] = None

    def model_post_init(self, __context: Any) -> None:
        if not self.pipeline_stage:
            self.pipeline_stage = self.stage
        if not self.detail:
            self.detail = self.message
        if not self.reason:
            self.reason = self.message
        if not self.remediation:
            self.remediation = self.recommended_action


class DocumentAnalysisResponse(BaseModel):
    """Response returned upon processing or retrieving document analysis."""

    success: bool = True
    analysis_id: str
    document_id: str
    status: Literal[
        "PROCESSING",
        "COMPLETED",
        "FAILED",
        "FAILED_SECURITY_VALIDATION",
        "FAILED_SCHEMA_VALIDATION",
        "POLICY_BLOCKED",
    ]
    provider: Optional[str] = None
    model: Optional[str] = Field(default="NOT_SELECTED")
    purpose: str
    policy_version_id: Optional[str] = None
    policy_version_tag: Optional[str] = None
    applied_actions: Dict[str, str] = Field(default_factory=dict)
    sanitized_prompt_preview: str = Field(
        default="", description="Safe sanitized prompt copy (zero raw PII)."
    )
    analysis: Optional[StructuredDocumentAnalysis] = None
    page_analyses: Optional[List[PageAnalysisItem]] = Field(
        default=None, description="Page-wise analysis breakdown and observations."
    )
    trust_score: Optional[TrustScoreResponse] = None
    diagnostic: Optional[DiagnosticFailureInfo] = None
    review_status: Literal["PENDING", "APPROVED", "REJECTED"] = Field(default="PENDING")
    reviewer_notes: Optional[str] = None
    reviewed_at: Optional[str] = None
    created_at: str


class DocumentReviewRequest(BaseModel):
    """Payload for enterprise reviewer approval or rejection."""

    review_status: Literal["APPROVED", "REJECTED"] = Field(
        ..., description="Review outcome decision."
    )
    reviewer_notes: Optional[str] = Field(
        default=None, description="Compliance reviewer notes and rationale."
    )
    acknowledged_risks: List[str] = Field(
        default_factory=list, description="List of acknowledged risk categories."
    )


class DocumentReviewResponse(BaseModel):
    """Response returned upon completing enterprise review."""

    success: bool = True
    document_id: str
    analysis_id: str
    review_status: str
    reviewed_by: str
    reviewed_at: str
    reviewer_notes: Optional[str] = None


class TokenRestorationRequest(BaseModel):
    """Payload for requesting local token restoration for authorized review."""

    analysis_id: str = Field(..., description="ID of the completed document analysis.")


class TokenRestorationResponse(BaseModel):
    """Response returning local restored tokens strictly for authorized review."""

    success: bool = True
    analysis_id: str
    document_id: str
    restored_count: int
    restored_summary: str
    restored_observations: List[str]
    reinsertion_status: str
