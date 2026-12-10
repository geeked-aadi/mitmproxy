"""FastAPI endpoints for M10 Document Upload, Extraction, and Detection."""

import logging
import os
import re
from typing import Any, List, Optional

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)

from auth.auth_service import UserRecord
from auth.dependencies import get_access_service, require_enterprise
from config import settings
from detection.evaluator import DetectionEvaluator
from documents.document_service import DocumentService
from documents.file_validator import FileValidationError
from documents.pdf_generator import PDFReportGenerator
from llm.ollama_client import OllamaClient
from policy.policy_models import PurposeSummaryResponse
from schemas.analysis_schema import (
    DetectionEvaluationReport,
    DocumentAnalysisResponse,
    DocumentProcessRequest,
    DocumentReviewRequest,
    DocumentReviewResponse,
    LLMModelListResponse,
    TokenRestorationRequest,
    TokenRestorationResponse,
)
from schemas.document_schema import (
    DocumentEntityResponse,
    DocumentExtractionResponse,
    DocumentListResponse,
    DocumentStatusResponse,
    DocumentUploadResponse,
)

logger = logging.getLogger("privacy_gateway.documents.router")

document_router = APIRouter(prefix="/api/documents", tags=["Documents"])

_document_service: Optional[DocumentService] = None
_processing_service: Optional[Any] = None


def set_document_service(service: Optional[DocumentService]) -> None:
    """Register the active DocumentService singleton during FastAPI lifespan."""
    global _document_service
    _document_service = service


def set_processing_service(service: Optional[Any]) -> None:
    """Register the active DocumentProcessingService singleton during FastAPI lifespan."""
    global _processing_service
    _processing_service = service


def get_document_service(request: Request = None) -> DocumentService:
    """Return initialized DocumentService from app.state or fallback singleton."""
    if request is not None:
        state_svc = getattr(request.app.state, "document_service", None)
        if state_svc is not None:
            return state_svc
    if _document_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Document processing service is not initialized.",
        )
    return _document_service


def get_processing_service(request: Request = None) -> Any:
    """Return initialized DocumentProcessingService from app.state or fallback singleton."""
    if request is not None:
        state_svc = getattr(request.app.state, "processing_service", None)
        if state_svc is not None:
            return state_svc
    if _processing_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Document intelligent processing service is not initialized.",
        )
    return _processing_service


@document_router.post(
    "/upload",
    response_model=DocumentUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and process document",
)
async def upload_document(
    request: Request,
    file: UploadFile = File(..., description="Document file (PDF, DOCX, XLSX, CSV, JSON, TXT)"),
    purpose: str = Form("GENERAL", description="Policy purpose (e.g., LOAN_PROCESSING, KYC, GENERAL)"),
    notes: Optional[str] = Form(None, description="Optional metadata or upload context"),
    current_user: UserRecord = Depends(require_enterprise),
    doc_service: DocumentService = Depends(get_document_service),
) -> DocumentUploadResponse:
    """Upload document, parse content, detect PII and business fields, and evaluate enterprise policy."""
    enterprise_id = current_user.user_id

    # Read uploaded bytes into memory (stream size validated)
    try:
        content = await file.read()
    except Exception as exc:
        logger.warning("Failed to read uploaded file stream: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to read uploaded file payload.",
        ) from exc

    # Fetch enterprise approved permissions for the requested purpose
    access_service = get_access_service(request)
    enterprise_perms = access_service.get_active_permissions_map(
        enterprise_id=enterprise_id,
        purpose=purpose,
    )

    try:
        result = doc_service.process_document(
            file_bytes=content,
            original_filename=file.filename or "upload.bin",
            content_type=file.content_type or "application/octet-stream",
            enterprise_id=enterprise_id,
            purpose=purpose,
            enterprise_permissions=enterprise_perms,
        )
        return DocumentUploadResponse(
            success=True,
            document_id=result["document_id"],
            original_filename=result["original_filename"],
            file_format=result["file_format"],
            file_size_bytes=result["file_size_bytes"],
            status=result["status"],
            purpose=result["purpose"],
            total_pages=result["total_pages"],
            total_characters=result["total_characters"],
            total_entities_detected=result["total_entities_detected"],
            policy_decision=result["policy_decision"],
            blocked_entity_types=result["blocked_entity_types"],
            created_at=result["created_at"],
        )
    except FileValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during document processing: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error processing document.",
        ) from exc


@document_router.get(
    "",
    response_model=DocumentListResponse,
    summary="List uploaded documents",
)
def list_documents(
    current_user: UserRecord = Depends(require_enterprise),
    doc_service: DocumentService = Depends(get_document_service),
) -> DocumentListResponse:
    """Return all document records belonging to the authenticated enterprise."""
    docs = doc_service.list_documents(enterprise_id=current_user.user_id)
    return DocumentListResponse(
        success=True,
        total=len(docs),
        documents=docs,
    )


@document_router.get(
    "/{document_id}/status",
    response_model=DocumentStatusResponse,
    summary="Get document processing status",
)
def get_document_status(
    document_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    doc_service: DocumentService = Depends(get_document_service),
) -> DocumentStatusResponse:
    """Retrieve document status with strict tenant isolation."""
    status_resp = doc_service.get_document_status(
        document_id=document_id,
        enterprise_id=current_user.user_id,
    )
    if status_resp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Document '{document_id}' not found.",
        )
    return status_resp


@document_router.get(
    "/{document_id}/extraction",
    response_model=DocumentExtractionResponse,
    summary="Get sanitized document extraction and tabular preview",
)
def get_document_extraction(
    document_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    doc_service: DocumentService = Depends(get_document_service),
) -> DocumentExtractionResponse:
    """Retrieve sanitized document preview and extracted tables (raw PII values are masked)."""
    resp = doc_service.get_document_extraction(
        document_id=document_id,
        enterprise_id=current_user.user_id,
    )
    if resp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Document '{document_id}' not found.",
        )
    return resp


@document_router.get(
    "/{document_id}/entities",
    response_model=DocumentEntityResponse,
    summary="Get detected entities and policy outcomes",
)
def get_document_entities(
    document_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    doc_service: DocumentService = Depends(get_document_service),
) -> DocumentEntityResponse:
    """Retrieve detected entities, sources, and policy outcomes (raw values are masked)."""
    resp = doc_service.get_document_entities(
        document_id=document_id,
        enterprise_id=current_user.user_id,
    )
    if resp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Document '{document_id}' not found.",
        )
    return DocumentEntityResponse(**resp)


@document_router.get(
    "/purposes",
    response_model=List[PurposeSummaryResponse],
    summary="List active processing purposes available for enterprise documents",
)
def get_available_purposes(
    request: Request,
    current_user: UserRecord = Depends(require_enterprise),
) -> List[PurposeSummaryResponse]:
    """Retrieve list of canonical active purposes for document processing and access requests."""
    canonical_codes = ["GENERAL", "KYC", "LOAN_PROCESSING", "CUSTOMER_SUPPORT", "INSURANCE"]
    policy_svc = getattr(request.app.state, "policy_service", None)
    if policy_svc is None:
        return [
            PurposeSummaryResponse(
                purpose_code=code,
                display_name=code.replace("_", " ").title(),
                description=f"DPDP-compliant data handling for {code.replace('_', ' ').lower()}.",
                is_active=True,
            )
            for code in canonical_codes
        ]
    purposes = policy_svc.list_purposes(active_only=True)
    canonical_list = [p for p in purposes if p.purpose_code in canonical_codes]
    canonical_list.sort(key=lambda p: canonical_codes.index(p.purpose_code))
    return canonical_list


@document_router.get(
    "/llm-models",
    response_model=LLMModelListResponse,
    summary="List available installed models for the specified AI provider",
)
def get_llm_models(
    provider: str = Query("ollama", description="AI provider ('ollama' or 'gemini')"),
    current_user: UserRecord = Depends(require_enterprise),
) -> LLMModelListResponse:
    """Retrieve list of locally installed Ollama models or configured Gemini models."""
    p = provider.strip().lower()
    if p == "ollama":
        try:
            ollama = OllamaClient()
            models = ollama.list_models()
            if models:
                default_m = settings.ollama_model if settings.ollama_model in models else models[0]
                return LLMModelListResponse(
                    provider="ollama",
                    available=True,
                    models=models,
                    default_model=default_m,
                )
            else:
                return LLMModelListResponse(
                    provider="ollama",
                    available=False,
                    models=[],
                    default_model="",
                    error="Ollama service is reachable on http://127.0.0.1:11434 but no models are installed. Run 'ollama pull <model>'.",
                )
        except Exception as exc:
            return LLMModelListResponse(
                provider="ollama",
                available=False,
                models=[],
                default_model="",
                error=f"Local Ollama service unreachable at http://127.0.0.1:11434 ({type(exc).__name__}). Ensure Ollama is running.",
            )
    elif p == "gemini":
        gemini_key = os.getenv("GEMINI_API_KEY", settings.gemini_api_key)
        available = bool(gemini_key)
        return LLMModelListResponse(
            provider="gemini",
            available=available,
            models=["gemini-3.8-flash", "gemini-2.5-pro", "gemini-2.5-flash"],
            default_model="gemini-3.8-flash",
            error=None if available else "GEMINI_API_KEY is not configured.",
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported provider '{provider}'. Must be 'ollama' or 'gemini'.",
        )


@document_router.get(
    "/model-evaluation",
    response_model=DetectionEvaluationReport,
    summary="Retrieve detection accuracy, precision, recall, and F1 metrics against ground-truth dataset",
)
def get_model_evaluation(
    current_user: UserRecord = Depends(require_enterprise),
) -> DetectionEvaluationReport:
    """Calculate standardized evaluation metrics across Presidio, GLiNER, and custom recognizers."""
    evaluator = DetectionEvaluator()
    return evaluator.evaluate()


@document_router.post(
    "/{document_id}/process",
    response_model=DocumentAnalysisResponse,
    summary="Process document with intelligent privacy gateway & LLM segregation",
)
@document_router.post(
    "/{document_id}/analysis",
    response_model=DocumentAnalysisResponse,
    summary="Process document with intelligent privacy gateway & LLM segregation (alias)",
)
def process_document(
    document_id: str,
    payload: DocumentProcessRequest,
    current_user: UserRecord = Depends(require_enterprise),
    proc_service: Any = Depends(get_processing_service),
) -> DocumentAnalysisResponse:
    """Analyze document content via explicitly selected LLM with zero raw PII exposure and explainable trust scoring."""
    return proc_service.process_document_llm(
        document_id=document_id,
        enterprise_id=current_user.user_id,
        purpose=payload.purpose,
        provider_name=payload.provider,
        model_name=payload.model,
    )


@document_router.get(
    "/{document_id}/analysis",
    response_model=DocumentAnalysisResponse,
    summary="Get latest document LLM analysis and trust score",
)
def get_document_analysis(
    document_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    proc_service: Any = Depends(get_processing_service),
) -> DocumentAnalysisResponse:
    """Retrieve structured analysis, risk indicators, and trust breakdown enforcing tenant isolation."""
    resp = proc_service.get_document_analysis(
        document_id=document_id,
        enterprise_id=current_user.user_id,
    )
    if resp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No analysis record found for document '{document_id}'.",
        )
    return resp


@document_router.post(
    "/{document_id}/review",
    response_model=DocumentReviewResponse,
    summary="Submit enterprise review and acknowledgment for document analysis",
)
def review_document_analysis(
    document_id: str,
    payload: DocumentReviewRequest,
    current_user: UserRecord = Depends(require_enterprise),
    proc_service: Any = Depends(get_processing_service),
) -> DocumentReviewResponse:
    """Submit approval or rejection with reviewer notes enforcing tenant isolation."""
    return proc_service.review_analysis(
        document_id=document_id,
        enterprise_id=current_user.user_id,
        review_data=payload,
    )


@document_router.post(
    "/{document_id}/restore-tokens",
    response_model=TokenRestorationResponse,
    summary="Authorized local token restoration for enterprise review",
)
def restore_document_tokens(
    document_id: str,
    payload: TokenRestorationRequest,
    current_user: UserRecord = Depends(require_enterprise),
    proc_service: Any = Depends(get_processing_service),
) -> TokenRestorationResponse:
    """Locally restore <TOKEN> placeholders within 900s TTL. [MASKED_*] values are never restored."""
    return proc_service.restore_tokens_for_review(
        document_id=document_id,
        analysis_id=payload.analysis_id,
        enterprise_id=current_user.user_id,
    )


@document_router.get(
    "/{document_id}/pdf-report",
    summary="Generate and download approved DPDP compliance & underwriting PDF report",
)
def download_pdf_report(
    document_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    doc_service: DocumentService = Depends(get_document_service),
    proc_service: Any = Depends(get_processing_service),
) -> Response:
    """Generate publication-grade PDF report. Requires manual review approval."""
    analysis = proc_service.get_document_analysis(
        document_id=document_id,
        enterprise_id=current_user.user_id,
    )
    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No analysis record found for document '{document_id}'.",
        )
    if analysis.review_status != "APPROVED":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="PDF report can only be generated after the document analysis has been manually reviewed and APPROVED.",
        )

    docs = doc_service.list_documents(enterprise_id=current_user.user_id)
    matched_doc = next((d for d in docs if d.document_id == document_id), None)
    doc_filename = matched_doc.original_filename if matched_doc else f"Document_{document_id[:8]}"
    file_format = matched_doc.file_format if matched_doc else "TXT"
    page_count = matched_doc.total_pages if (matched_doc and matched_doc.total_pages) else 1

    eval_report = None
    try:
        eval_report = DetectionEvaluator().evaluate()
    except Exception:
        pass

    # Retrieve authorized token mapping for approved document
    token_mapping = proc_service.get_authorized_token_mapping(
        document_id=document_id,
        enterprise_id=current_user.user_id,
        analysis_id=analysis.analysis_id,
    )

    try:
        pdf_bytes = PDFReportGenerator.generate_report(
            analysis_resp=analysis,
            document_filename=doc_filename,
            file_format=file_format,
            page_count=page_count,
            evaluation_report=eval_report,
            token_mapping=token_mapping,
        )
    except Exception as exc:
        logger.exception("Failed to generate PDF report: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate PDF report: {exc}",
        ) from exc

    clean_fname = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", doc_filename)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename=\"MineArena_Report_{clean_fname}_{document_id[:8]}.pdf\"",
            "Content-Type": "application/pdf",
        },
    )
