"""Comprehensive test suite for Image Privacy Scanner.

Covers:
1. JPG upload and processing
2. PNG upload and processing
3. OCR extraction and text recognition
4. Sensitive entity detection (Person, Address, Location, Email, Phone, PAN, Aadhaar)
5. Bounding-box localization and Gaussian blur application
6. Redacted image retrieval and download endpoint
7. Original image comparison endpoint
8. Invalid image format and corrupted image rejection
9. Oversized image rejection (> 15MB)
10. Tenant isolation and access controls
11. Ground-truth benchmark evaluation metrics
"""

import io
import os
import shutil
import tempfile
import cv2
import numpy as np
from PIL import Image, ImageDraw
import pytest
from fastapi.testclient import TestClient

from auth.auth_service import UserRecord
from images.image_processing_service import ImageProcessingService
from images.image_router import set_image_service
import main


def create_test_image(text_lines, format="PNG", size=(700, 300)):
    """Generate in-memory test image with clear text."""
    img = Image.new("RGB", size, color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    y = 30
    for line in text_lines:
        draw.text((40, y), line, fill=(0, 0, 0))
        y += 45

    buf = io.BytesIO()
    img.save(buf, format=format)
    return buf.getvalue()


@pytest.fixture(scope="module")
def image_service_fixture():
    """Create isolated ImageProcessingService using temp directory."""
    temp_dir = tempfile.mkdtemp(prefix="test_images_")
    # Copy models (easyocr, yunet, yolo) into isolated test service directory
    for m in ["easyocr", "yunet", "yolo"]:
        src_models = os.path.abspath(os.path.join("data", "models", m))
        dst_models = os.path.join(temp_dir, "models", m)
        if os.path.exists(src_models):
            os.makedirs(os.path.dirname(dst_models), exist_ok=True)
            try:
                shutil.copytree(src_models, dst_models)
            except Exception:
                pass

    service = ImageProcessingService(data_dir=temp_dir)
    set_image_service(service)
    yield service
    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture
def mock_enterprise_user():
    return UserRecord(
        user_id="ent-corp-01",
        email="enterprise@minearena.com",
        password_hash="fake_hash",
        role="ENTERPRISE",
        account_status="APPROVED",
        created_at="2026-11-13T00:00:00Z",
    )


@pytest.fixture
def mock_enterprise_user_b():
    return UserRecord(
        user_id="ent-corp-02",
        email="competitor@minearena.com",
        password_hash="fake_hash",
        role="ENTERPRISE",
        account_status="APPROVED",
        created_at="2026-11-13T00:00:00Z",
    )


def test_png_upload_and_ocr_detection(image_service_fixture):
    """Test PNG image scan, OCR extraction, and PII entity detection."""
    lines = [
        "Customer Name: Rajesh Kumar",
        "Residential Address: No. 42 MG Road, Bengaluru, Karnataka",
        "Mobile Phone: +91 9876543210",
        "Official Email: rajesh.kumar@example.com",
        "Income Tax PAN: ABCDE1234F",
    ]
    img_bytes = create_test_image(lines, format="PNG")

    resp = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="sample_customer_kyc.png",
        enterprise_id="ent-corp-01",
        blur_strength=25,
    )

    assert resp.image_id is not None
    assert resp.enterprise_id == "ent-corp-01"
    assert resp.file_format == "PNG"
    assert resp.total_detected_entities > 0
    assert resp.category_summary.total_entities == resp.total_detected_entities

    # Verify category counts detected
    categories = [e.entity_type for e in resp.detected_entities]
    assert "PAN" in categories or "PHONE" in categories or "EMAIL" in categories or "ADDRESS" in categories

    # Verify bounding box validity
    for ent in resp.detected_entities:
        bx, by, bw, bh = ent.bbox
        assert bx >= 0 and by >= 0
        assert bw > 0 and bh > 0
        assert bx + bw <= resp.image_width
        assert by + bh <= resp.image_height


def test_jpg_upload_and_blur_application(image_service_fixture):
    """Test JPG image scan and verify OpenCV Gaussian blurring modifies image pixels."""
    lines = [
        "Cardholder: Priya Sharma",
        "PAN: BCDFE5678G",
        "Address: Sector 14, Gurugram, Haryana",
    ]
    img_bytes = create_test_image(lines, format="JPEG")

    resp = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="pan_card.jpg",
        enterprise_id="ent-corp-01",
        blur_strength=30,
    )

    assert resp.file_format == "JPG"
    orig_path = image_service_fixture.get_image_filepath(resp.image_id, "ent-corp-01", "original")
    redact_path = image_service_fixture.get_image_filepath(resp.image_id, "ent-corp-01", "redacted")

    assert os.path.exists(orig_path)
    assert os.path.exists(redact_path)

    # Read original and redacted images with OpenCV
    orig_img = cv2.imread(orig_path)
    redact_img = cv2.imread(redact_path)

    assert orig_img.shape == redact_img.shape

    # If sensitive entities were detected, redacted image should differ from original in ROI
    if resp.total_detected_entities > 0:
        ent = resp.detected_entities[0]
        bx, by, bw, bh = ent.bbox
        orig_roi = orig_img[by:by+bh, bx:bx+bw]
        redact_roi = redact_img[by:by+bh, bx:bx+bw]
        # Pixels must not be identical due to Gaussian blur
        assert not np.array_equal(orig_roi, redact_roi)


def test_invalid_image_format_rejection(image_service_fixture):
    """Verify rejection of invalid formats (e.g. .exe, .txt)."""
    with pytest.raises(ValueError, match="Unsupported image format"):
        image_service_fixture.scan_and_redact_image(
            image_bytes=b"fake data",
            original_filename="malicious.exe",
            enterprise_id="ent-corp-01",
        )


def test_corrupted_image_data_rejection(image_service_fixture):
    """Verify rejection of corrupted image bytes."""
    with pytest.raises(ValueError, match="Corrupted or invalid image data"):
        image_service_fixture.scan_and_redact_image(
            image_bytes=b"not an image",
            original_filename="broken.png",
            enterprise_id="ent-corp-01",
        )


def test_oversized_image_rejection(image_service_fixture):
    """Verify rejection of files exceeding 15MB limit."""
    oversized = b"0" * (16 * 1024 * 1024)
    with pytest.raises(ValueError, match="exceeds maximum permitted limit"):
        image_service_fixture.scan_and_redact_image(
            image_bytes=oversized,
            original_filename="huge.jpg",
            enterprise_id="ent-corp-01",
        )


def test_tenant_isolation(image_service_fixture):
    """Verify Enterprise A cannot view or download Enterprise B's images."""
    lines = ["Name: Alice Wonder", "Phone: +91 9999988888"]
    img_bytes = create_test_image(lines, format="PNG")

    resp_a = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="tenant_a.png",
        enterprise_id="ent-corp-01",
    )

    # Tenant B tries to get details for Tenant A's image
    details_for_b = image_service_fixture.get_image_details(resp_a.image_id, "ent-corp-02")
    assert details_for_b is None

    # Tenant B tries to get filepath for Tenant A's image
    path_for_b = image_service_fixture.get_image_filepath(resp_a.image_id, "ent-corp-02", "redacted")
    assert path_for_b is None


def test_benchmark_evaluation(image_service_fixture):
    """Verify ground-truth evaluation metrics computation."""
    eval_resp = image_service_fixture.evaluate_ground_truth(
        dataset_name="Test-Identity-Benchmark",
        samples=[],
    )

    assert eval_resp.dataset_name == "Test-Identity-Benchmark"
    assert eval_resp.total_samples > 0
    assert eval_resp.total_ground_truth_entities > 0
    assert 0.0 <= eval_resp.overall_precision <= 1.0
    assert 0.0 <= eval_resp.overall_recall <= 1.0
    assert 0.0 <= eval_resp.overall_f1 <= 1.0
    assert len(eval_resp.per_category) > 0


def test_api_endpoints_directly(image_service_fixture, mock_enterprise_user):
    """Test full Image Privacy Scanner API router endpoints."""
    from fastapi import UploadFile
    from images.image_router import (
        scan_image,
        get_image_details,
        get_original_image,
        get_redacted_image,
        download_redacted_image,
        list_image_scans,
        evaluate_image_model,
    )
    from images.image_schema import ImageEvaluationRequest

    # 1. POST /api/images/scan
    img_bytes = create_test_image(["Name: Dev User", "Email: dev@test.com", "PAN: PQRST9876U"])
    upload = UploadFile(filename="test_kyc.png", file=io.BytesIO(img_bytes))

    scan_res = scan_image(
        file=upload,
        blur_strength=25,
        current_user=mock_enterprise_user,
        service=image_service_fixture,
    )
    assert scan_res.image_id is not None
    assert scan_res.file_format == "PNG"
    assert scan_res.total_detected_entities > 0

    # 2. GET /api/images/{image_id}/details
    det_resp = get_image_details(
        image_id=scan_res.image_id,
        current_user=mock_enterprise_user,
        service=image_service_fixture,
    )
    assert det_resp.image_id == scan_res.image_id
    assert det_resp.original_filename == "test_kyc.png"

    # 3. GET /api/images/{image_id}/original
    orig_resp = get_original_image(
        image_id=scan_res.image_id,
        current_user=mock_enterprise_user,
        service=image_service_fixture,
    )
    assert orig_resp.status_code == 200
    assert orig_resp.media_type.startswith("image/")

    # 4. GET /api/images/{image_id}/redacted
    redact_resp = get_redacted_image(
        image_id=scan_res.image_id,
        current_user=mock_enterprise_user,
        service=image_service_fixture,
    )
    assert redact_resp.status_code == 200
    assert redact_resp.media_type.startswith("image/")

    # 5. GET /api/images/{image_id}/download
    dl_resp = download_redacted_image(
        image_id=scan_res.image_id,
        current_user=mock_enterprise_user,
        service=image_service_fixture,
    )
    assert dl_resp.status_code == 200
    assert "privacy_protected_" in dl_resp.filename

    # 6. GET /api/images/history
    hist_resp = list_image_scans(
        limit=10,
        current_user=mock_enterprise_user,
        service=image_service_fixture,
    )
    assert hist_resp.total_count >= 1

    # 7. POST /api/images/evaluate
    eval_resp = evaluate_image_model(
        request=ImageEvaluationRequest(dataset_name="API-Benchmark"),
        current_user=mock_enterprise_user,
        service=image_service_fixture,
    )
    assert eval_resp.dataset_name == "API-Benchmark"
    assert eval_resp.overall_f1 >= 0.0


def test_single_person_face_blur(image_service_fixture):
    """Test single-person photo face detection, confidence, padding, and Face Blur mode."""
    import skimage.data

    astro_rgb = skimage.data.astronaut()
    # Encode as JPEG bytes
    astro_bgr = cv2.cvtColor(astro_rgb, cv2.COLOR_RGB2BGR)
    _, buf = cv2.imencode(".jpg", astro_bgr)
    img_bytes = buf.tobytes()

    resp = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="portrait_astronaut.jpg",
        enterprise_id="ent-corp-01",
        blur_strength=30,
        privacy_mode="face_blur",
    )

    assert resp.privacy_mode == "face_blur"
    assert resp.faces_count >= 1

    face_ents = [e for e in resp.detected_entities if e.entity_type == "FACE"]
    assert len(face_ents) >= 1

    face = face_ents[0]
    assert face.confidence > 0.0
    bx, by, bw, bh = face.bbox
    assert bw > 10 and bh > 10
    assert bx >= 0 and by >= 0
    assert face.action == "BLUR"

    # Verify pixels are blurred on disk
    orig_path = image_service_fixture.get_image_filepath(resp.image_id, "ent-corp-01", "original")
    redact_path = image_service_fixture.get_image_filepath(resp.image_id, "ent-corp-01", "redacted")
    orig_img = cv2.imread(orig_path)
    redact_img = cv2.imread(redact_path)

    # Face region in redacted image must not equal original
    assert not np.array_equal(orig_img[by:by+bh, bx:bx+bw], redact_img[by:by+bh, bx:bx+bw])


def test_group_photo_and_small_faces_detection(image_service_fixture):
    """Test group photo with multiple people, small faces, and Complete Privacy mode."""
    import ultralytics
    pkg_dir = os.path.dirname(ultralytics.__file__)
    bus_path = os.path.join(pkg_dir, "assets", "bus.jpg")
    assert os.path.exists(bus_path)

    with open(bus_path, "rb") as f:
        img_bytes = f.read()

    resp = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="group_street_bus.jpg",
        enterprise_id="ent-corp-01",
        blur_strength=25,
        privacy_mode="complete_privacy",
    )

    assert resp.privacy_mode == "complete_privacy"
    # Bus image contains multiple people and faces
    assert resp.faces_count >= 1
    assert resp.people_count >= 1
    assert resp.total_detected_entities >= 2

    # Verify all detected entities are set to BLUR in complete_privacy
    for ent in resp.detected_entities:
        assert ent.action == "BLUR"


def test_side_facing_and_full_body_person_blur(image_service_fixture):
    """Test side-facing faces, full bodies, and Full Person Blur mode."""
    import ultralytics
    pkg_dir = os.path.dirname(ultralytics.__file__)
    zidane_path = os.path.join(pkg_dir, "assets", "zidane.jpg")
    assert os.path.exists(zidane_path)

    with open(zidane_path, "rb") as f:
        img_bytes = f.read()

    resp = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="players_action.jpg",
        enterprise_id="ent-corp-01",
        blur_strength=35,
        privacy_mode="person_blur",
    )

    assert resp.privacy_mode == "person_blur"
    assert resp.people_count >= 1
    assert resp.faces_count >= 1

    person_ents = [e for e in resp.detected_entities if e.entity_type == "PERSON_BODY"]
    assert len(person_ents) >= 1
    for pe in person_ents:
        assert pe.action == "BLUR"
        px, py, pw, ph = pe.bbox
        assert pw > 20 and ph > 20


def test_combined_people_and_sensitive_text(image_service_fixture):
    """Test image containing both human presence and sensitive PII text."""
    import skimage.data

    astro_rgb = skimage.data.astronaut()  # 512x512
    # Create larger canvas: image on left, KYC details on right
    canvas = Image.new("RGB", (1000, 512), color=(255, 255, 255))
    canvas.paste(Image.fromarray(astro_rgb), (0, 0))

    draw = ImageDraw.Draw(canvas)
    text_lines = [
        "Cardholder: Col. Eileen Collins",
        "PAN Number: ABCDE5432F",
        "Phone: +91 9123456789",
        "Email: eileen.collins@example.com",
        "Address: Indiranagar, Bengaluru, Karnataka",
    ]
    y = 50
    for line in text_lines:
        draw.text((540, y), line, fill=(0, 0, 0))
        y += 60

    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    img_bytes = buf.getvalue()

    resp = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="astronaut_kyc_card.png",
        enterprise_id="ent-corp-01",
        blur_strength=25,
        privacy_mode="complete_privacy",
    )

    assert resp.faces_count >= 1
    assert resp.sensitive_text_count >= 1
    assert resp.total_detected_entities >= 2
    assert resp.category_summary.face_count >= 1


def test_privacy_mode_isolation_behavior(image_service_fixture):
    """Verify selective blurring actions across the 3 privacy modes."""
    import skimage.data
    astro_rgb = skimage.data.astronaut()
    canvas = Image.new("RGB", (900, 512), color=(255, 255, 255))
    canvas.paste(Image.fromarray(astro_rgb), (0, 0))
    draw = ImageDraw.Draw(canvas)
    draw.text((530, 80), "PAN: BCDFE9999K", fill=(0, 0, 0))
    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    img_bytes = buf.getvalue()

    # 1. Face blur mode -> only FACE is BLUR, text is DETECTED
    resp_face = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="mode_test.png",
        enterprise_id="ent-corp-01",
        privacy_mode="face_blur",
    )
    for ent in resp_face.detected_entities:
        if ent.entity_type == "FACE":
            assert ent.action == "BLUR"
        elif ent.entity_type == "PAN":
            assert ent.action == "DETECTED"

    # 2. Person blur mode -> FACE and PERSON_BODY are BLUR, text is DETECTED
    resp_person = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="mode_test.png",
        enterprise_id="ent-corp-01",
        privacy_mode="person_blur",
    )
    for ent in resp_person.detected_entities:
        if ent.entity_type in {"FACE", "PERSON_BODY"}:
            assert ent.action == "BLUR"
        elif ent.entity_type == "PAN":
            assert ent.action == "DETECTED"

    # 3. Complete privacy mode -> everything is BLUR
    resp_complete = image_service_fixture.scan_and_redact_image(
        image_bytes=img_bytes,
        original_filename="mode_test.png",
        enterprise_id="ent-corp-01",
        privacy_mode="complete_privacy",
    )
    for ent in resp_complete.detected_entities:
        assert ent.action == "BLUR"
