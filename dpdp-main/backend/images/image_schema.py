"""Pydantic schemas for Image Privacy Scanner."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ImageScanEntityItem(BaseModel):
    """Detected sensitive entity with bounding box coordinates and redaction action."""

    entity_type: str = Field(..., description="Entity category, e.g. PERSON, ADDRESS, LOCATION, EMAIL, PHONE, PAN, AADHAAR.")
    text: str = Field(..., description="Recognized sensitive text.")
    confidence: float = Field(..., description="Detection and OCR combined confidence score (0.0 - 1.0).")
    bbox: List[int] = Field(..., description="Bounding box [x, y, width, height] in pixel coordinates.")
    action: str = Field(default="BLUR", description="Applied privacy action, e.g. BLUR.")


class ImageScanCategorySummary(BaseModel):
    """Categorical count summary of sensitive information detected in image."""

    face_count: int = 0
    person_body_count: int = 0
    person_count: int = 0
    address_count: int = 0
    location_count: int = 0
    email_count: int = 0
    phone_count: int = 0
    pan_count: int = 0
    aadhaar_count: int = 0
    other_count: int = 0
    total_entities: int = 0


class ImageScanResponse(BaseModel):
    """Response payload for image privacy scan with before/after links and detections."""

    model_config = ConfigDict(extra="ignore")

    image_id: str
    enterprise_id: str
    original_filename: str
    file_format: str
    image_width: int
    image_height: int
    file_size_bytes: int
    ocr_engine: str = "EasyOCR"
    privacy_mode: str = "complete_privacy"
    faces_count: int = 0
    people_count: int = 0
    sensitive_text_count: int = 0
    total_detected_entities: int
    category_summary: ImageScanCategorySummary
    detected_entities: List[ImageScanEntityItem] = Field(default_factory=list)
    requires_manual_review: bool = False
    review_reasons: List[str] = Field(default_factory=list)
    blur_strength: int = 25
    processing_time_ms: float = 0.0
    original_image_url: str
    redacted_image_url: str
    download_url: str
    created_at: str


class ImageScanHistoryItem(BaseModel):
    """Summary item for scan history listing."""

    image_id: str
    original_filename: str
    file_format: str
    image_width: int
    image_height: int
    file_size_bytes: int
    privacy_mode: str = "complete_privacy"
    faces_count: int = 0
    people_count: int = 0
    sensitive_text_count: int = 0
    total_detected_entities: int
    requires_manual_review: bool
    blur_strength: int
    created_at: str


class ImageScanHistoryResponse(BaseModel):
    """Response for scan history list."""

    scans: List[ImageScanHistoryItem]
    total_count: int


# --- Model Evaluation & Benchmark Schemas ---

class GroundTruthEntity(BaseModel):
    """Annotated ground-truth entity with expected bounding box and label."""

    entity_type: str
    text: str
    bbox: List[int]  # [x, y, width, height]


class AnnotatedImageSample(BaseModel):
    """Test sample for ground-truth benchmark evaluation."""

    sample_id: str
    image_filename: str
    annotations: List[GroundTruthEntity]


class ImageEvaluationRequest(BaseModel):
    """Request payload to run model evaluation against annotated test samples."""

    dataset_name: str = "Indian-Identity-Document-Benchmark-v1"
    samples: List[AnnotatedImageSample] = Field(default_factory=list)


class CategoryEvaluationMetric(BaseModel):
    """Per-category precision, recall, and F1."""

    precision: float
    recall: float
    f1_score: float
    true_positives: int
    false_positives: int
    false_negatives: int
    support: int


class ImageEvaluationResponse(BaseModel):
    """Evaluation benchmark response with genuine calculated metrics."""

    dataset_name: str
    total_samples: int
    total_ground_truth_entities: int
    total_detected_entities: int
    true_positives: int
    false_positives: int
    false_negatives: int
    overall_precision: float
    overall_recall: float
    overall_f1: float
    per_category: Dict[str, CategoryEvaluationMetric]
    evaluation_timestamp: str
