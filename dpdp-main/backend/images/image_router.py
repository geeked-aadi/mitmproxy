"""FastAPI Router for Image Privacy Scanner."""

import logging
import mimetypes
import os
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import FileResponse

from auth.auth_service import UserRecord
from auth.dependencies import require_enterprise
from images.image_processing_service import ImageProcessingService
from images.image_schema import (
    ImageEvaluationRequest,
    ImageEvaluationResponse,
    ImageScanHistoryResponse,
    ImageScanResponse,
)

logger = logging.getLogger("privacy_gateway.images")

router = APIRouter(prefix="/api/images", tags=["Image Privacy Scanner"])

_image_service: Optional[ImageProcessingService] = None


def get_image_service() -> ImageProcessingService:
    """Return initialized ImageProcessingService singleton."""
    global _image_service
    if _image_service is None:
        _image_service = ImageProcessingService()
    return _image_service


def set_image_service(service: Optional[ImageProcessingService]) -> None:
    """Explicitly inject an ImageProcessingService instance."""
    global _image_service
    _image_service = service


@router.post(
    "/scan",
    response_model=ImageScanResponse,
    summary="Upload and scan an image for sensitive PII and apply Gaussian blurring.",
)
def scan_image(
    file: UploadFile = File(..., description="Image file (JPG, JPEG, PNG, WEBP)"),
    blur_strength: int = Form(25, ge=5, le=60, description="Configurable Gaussian blur intensity"),
    privacy_mode: str = Form("complete_privacy", description="Privacy mode: face_blur, person_blur, complete_privacy"),
    current_user: UserRecord = Depends(require_enterprise),
    service: ImageProcessingService = Depends(get_image_service),
) -> ImageScanResponse:
    """Upload an image to detect sensitive personal information and generate a privacy-redacted copy."""
    content = file.file.read()
    if not content:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded image file is empty.",
        )

    enterprise_id = getattr(current_user, "enterprise_id", None) or current_user.user_id
    mode_str = privacy_mode if isinstance(privacy_mode, str) else getattr(privacy_mode, "default", "complete_privacy")
    if not isinstance(mode_str, str):
        mode_str = "complete_privacy"

    try:
        scan_result = service.scan_and_redact_image(
            image_bytes=content,
            original_filename=file.filename or "uploaded_image.png",
            enterprise_id=enterprise_id,
            blur_strength=blur_strength,
            privacy_mode=mode_str,
        )
        return scan_result
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        logger.exception("Image scan failed: %s", e)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Image processing failed: {str(e)}",
        )


@router.get(
    "/history",
    response_model=ImageScanHistoryResponse,
    summary="List recent image scans for current enterprise.",
)
def list_image_scans(
    limit: int = Query(50, ge=1, le=100),
    current_user: UserRecord = Depends(require_enterprise),
    service: ImageProcessingService = Depends(get_image_service),
) -> ImageScanHistoryResponse:
    """Retrieve history of scanned images for tenant."""
    enterprise_id = getattr(current_user, "enterprise_id", None) or current_user.user_id
    scans = service.list_scans(enterprise_id, limit=limit)
    return ImageScanHistoryResponse(scans=scans, total_count=len(scans))


@router.get(
    "/{image_id}/details",
    response_model=ImageScanResponse,
    summary="Get scan metadata, category counts, and detected bounding boxes.",
)
def get_image_details(
    image_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    service: ImageProcessingService = Depends(get_image_service),
) -> ImageScanResponse:
    """Fetch scan details enforcing tenant isolation."""
    enterprise_id = getattr(current_user, "enterprise_id", None) or current_user.user_id
    details = service.get_image_details(image_id, enterprise_id)
    if not details:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Image scan '{image_id}' not found.",
        )
    return details


@router.get(
    "/{image_id}/original",
    summary="Stream or view the original image for comparison preview.",
)
def get_original_image(
    image_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    service: ImageProcessingService = Depends(get_image_service),
):
    """Serve the original image for authorized comparison display."""
    enterprise_id = getattr(current_user, "enterprise_id", None) or current_user.user_id
    file_path = service.get_image_filepath(image_id, enterprise_id, variant="original")
    if not file_path or not os.path.exists(file_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Original image not found or access denied.",
        )

    mime_type, _ = mimetypes.guess_type(file_path)
    return FileResponse(file_path, media_type=mime_type or "image/png")


@router.get(
    "/{image_id}/redacted",
    summary="Stream or view the OpenCV-redacted privacy-protected image.",
)
def get_redacted_image(
    image_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    service: ImageProcessingService = Depends(get_image_service),
):
    """Serve the privacy-redacted image for preview."""
    enterprise_id = getattr(current_user, "enterprise_id", None) or current_user.user_id
    file_path = service.get_image_filepath(image_id, enterprise_id, variant="redacted")
    if not file_path or not os.path.exists(file_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Redacted image not found or access denied.",
        )

    mime_type, _ = mimetypes.guess_type(file_path)
    return FileResponse(file_path, media_type=mime_type or "image/png")


@router.get(
    "/{image_id}/download",
    summary="Download the privacy-protected redacted image.",
)
def download_redacted_image(
    image_id: str,
    current_user: UserRecord = Depends(require_enterprise),
    service: ImageProcessingService = Depends(get_image_service),
):
    """Download the actual OpenCV-redacted output file."""
    enterprise_id = getattr(current_user, "enterprise_id", None) or current_user.user_id
    file_path = service.get_image_filepath(image_id, enterprise_id, variant="redacted")
    if not file_path or not os.path.exists(file_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Redacted image not found or access denied.",
        )

    details = service.get_image_details(image_id, enterprise_id)
    orig_name = details.original_filename if details else "image.png"
    download_filename = f"privacy_protected_{orig_name}"

    mime_type, _ = mimetypes.guess_type(file_path)
    return FileResponse(
        file_path,
        media_type=mime_type or "image/png",
        filename=download_filename,
        content_disposition_type="attachment",
    )


@router.post(
    "/evaluate",
    response_model=ImageEvaluationResponse,
    summary="Evaluate detection and bounding-box accuracy against annotated benchmark samples.",
)
def evaluate_image_model(
    request: ImageEvaluationRequest,
    current_user: UserRecord = Depends(require_enterprise),
    service: ImageProcessingService = Depends(get_image_service),
) -> ImageEvaluationResponse:
    """Benchmark precision, recall, and F1 metrics against ground-truth datasets."""
    eval_resp = service.evaluate_ground_truth(
        dataset_name=request.dataset_name,
        samples=request.samples,
    )
    return eval_resp
