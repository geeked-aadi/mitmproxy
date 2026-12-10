"""Comprehensive test suite for Phase 1: Dynamic Privacy Configuration & LLM Diagnostics."""

import json
import os
import uuid
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

from auth.auth_service import AuthService
from auth.jwt_handler import JWTHandler
from documents.processing_service import DocumentProcessingService
from main import app
from policy.policy_models import (
    CustomEntityCreateRequest,
    CustomEntityUpdateRequest,
    DynamicPurposeCreateRequest,
    DynamicPurposeUpdateRequest,
    PolicyAction,
)
from policy.policy_service import PolicyService, validate_safe_regex


@pytest.fixture
def test_client():
    with TestClient(app) as client:
        yield client


@pytest.fixture
def auth_tokens(test_client):
    """Generate dynamic authentication tokens for an admin and enterprise."""
    jwt_handler = JWTHandler()
    auth_svc: AuthService = app.state.auth_service

    ent_id = f"ent-dyn-{uuid.uuid4().hex[:8]}"
    admin_id = f"admin-dyn-{uuid.uuid4().hex[:8]}"

    user_ent = auth_svc.register_enterprise(f"{ent_id}@corp.com", "Password@123")
    auth_svc.set_account_status(user_ent.user_id, "APPROVED")
    user_admin = auth_svc.provision_admin(f"{admin_id}@minearena.internal", "AdminPass@123")

    token_ent = jwt_handler.create_access_token(user_ent.user_id, email=user_ent.email, role="ENTERPRISE")
    token_admin = jwt_handler.create_access_token(user_admin.user_id, email=user_admin.email, role="ADMIN")

    return {
        "enterprise": {"id": user_ent.user_id, "headers": {"Authorization": f"Bearer {token_ent}"}},
        "admin": {"id": user_admin.user_id, "headers": {"Authorization": f"Bearer {token_admin}"}},
    }


# ==============================================================================
# 1. CANONICAL PURPOSES & EXISTING ENTITY GOVERNANCE TESTS
# ==============================================================================
def test_baseline_canonical_purposes_and_native_entities_seeded(test_client, auth_tokens):
    """Verify the 5 canonical MineArena purposes and 16 native entities are seeded and accessible."""
    admin_headers = auth_tokens["admin"]["headers"]

    # 1. Check overview
    res = test_client.get("/api/admin/privacy-config", headers=admin_headers)
    assert res.status_code == 200
    overview = res.json()

    # Check 5 canonical purposes
    purpose_codes = {p["purpose_code"] for p in overview["purposes"]}
    expected_purposes = {"GENERAL", "KYC", "LOAN_PROCESSING", "CUSTOMER_SUPPORT", "INSURANCE"}
    assert expected_purposes.issubset(purpose_codes)

    # Check 16 supported native entities
    entities_res = test_client.get("/api/admin/privacy-config/entities", headers=admin_headers)
    assert entities_res.status_code == 200
    all_entities = entities_res.json()
    entity_types = {e["entity_type"] for e in all_entities}
    expected_entities = {
        "PERSON", "PAN", "AADHAAR", "GSTIN", "VOTER_ID", "PASSPORT",
        "ADDRESS", "LOCATION", "EMAIL", "PHONE", "CREDIT_CARD",
        "IP_ADDRESS", "URL", "IBAN", "LOAN_AMOUNT", "ANNUAL_INCOME",
    }
    assert expected_entities.issubset(entity_types)

    # Verify detection methods
    pan_ent = next(e for e in all_entities if e["entity_type"] == "PAN")
    assert pan_ent["detection_method"] == "EXISTING_PRESIDIO_RECOGNIZER"
    assert "display_name" in pan_ent and pan_ent["display_name"] is not None

    addr_ent = next(e for e in all_entities if e["entity_type"] == "ADDRESS")
    assert addr_ent["detection_method"] == "GLINER_LABEL"

    loan_ent = next(e for e in all_entities if e["entity_type"] == "LOAN_AMOUNT")
    assert loan_ent["detection_method"] == "CONTEXTUAL"


def test_admin_can_manage_existing_purpose_rules_and_deactivate(test_client, auth_tokens):
    """Admin edits rules for existing LOAN_PROCESSING purpose, removes an entity, and tests deactivation."""
    admin_headers = auth_tokens["admin"]["headers"]
    ent_headers = auth_tokens["enterprise"]["headers"]

    # 1. Update LOAN_PROCESSING: change PAN to MASK and add CREDIT_CARD
    rules_payload = {
        "rules": {
            "PERSON": "TOKENIZE",
            "PAN": "MASK",
            "AADHAAR": "MASK",
            "CREDIT_CARD": "TOKENIZE",
        },
        "change_summary": "Configured custom loan processing rules with card tokenization",
    }
    put_res = test_client.put(
        "/api/admin/privacy-config/purposes/LOAN_PROCESSING",
        json=rules_payload,
        headers=admin_headers,
    )
    assert put_res.status_code == 200
    updated_rules = put_res.json()["rules"]
    assert updated_rules["PAN"] == "MASK"
    assert updated_rules["CREDIT_CARD"] == "TOKENIZE"
    # GSTIN was removed, so it should not be in the rules map
    assert "GSTIN" not in updated_rules

    # 2. Deactivate a dynamic purpose using DELETE endpoint
    temp_code = f"DISCARD_{uuid.uuid4().hex[:6].upper()}"
    test_client.post(
        "/api/admin/privacy-config/purposes",
        json={
            "purpose_code": temp_code,
            "display_name": "Temporary Purpose",
            "rules": {"PERSON": "TOKENIZE"},
        },
        headers=admin_headers,
    )
    del_res = test_client.delete(f"/api/admin/privacy-config/purposes/{temp_code}", headers=admin_headers)
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "DEACTIVATED"

    # Enterprise active purposes should not list the deactivated purpose
    active_res = test_client.get("/api/documents/purposes", headers=ent_headers)
    active_codes = [p["purpose_code"] for p in active_res.json()]
    assert temp_code not in active_codes

    # 3. Clean up: Restore canonical baseline LOAN_PROCESSING rules
    test_client.put(
        "/api/admin/privacy-config/purposes/LOAN_PROCESSING",
        json={
            "rules": {
                "PERSON": "TOKENIZE",
                "PAN": "TOKENIZE",
                "AADHAAR": "MASK",
            },
            "change_summary": "Restored baseline LOAN_PROCESSING rules",
        },
        headers=admin_headers,
    )


def test_admin_can_create_and_list_dynamic_purpose(test_client, auth_tokens):
    """Platform admin creates a new dynamic purpose; enterprise can see it in active purposes."""
    admin_headers = auth_tokens["admin"]["headers"]
    ent_headers = auth_tokens["enterprise"]["headers"]

    purpose_code = f"AUDIT_PURPOSE_{uuid.uuid4().hex[:6].upper()}"
    payload = {
        "purpose_code": purpose_code,
        "display_name": "Compliance Audit Purpose",
        "description": "Dynamic purpose for testing compliance audits.",
        "mapping_ttl_seconds": 600,
        "rules": {
            "PERSON": "TOKENIZE",
            "PAN": "TOKENIZE",
            "AADHAAR": "MASK",
        },
        "change_summary": "Initial audit purpose registration",
    }

    # 1. Admin creates purpose -> 201 Created
    res = test_client.post("/api/admin/privacy-config/purposes", json=payload, headers=admin_headers)
    assert res.status_code == 201
    data = res.json()
    assert data["purpose_code"] == purpose_code
    assert data["mapping_ttl_seconds"] == 600
    assert data["rules"]["PERSON"] == "TOKENIZE"

    # 2. Enterprise retrieves active purposes -> new purpose appears
    ent_res = test_client.get("/api/documents/purposes", headers=ent_headers)
    assert ent_res.status_code == 200
    active_purposes = [p["purpose_code"] for p in ent_res.json()]
    assert purpose_code in active_purposes


def test_non_admin_cannot_create_or_update_purpose(test_client, auth_tokens):
    """Enterprise caller is forbidden from creating or updating dynamic purposes."""
    ent_headers = auth_tokens["enterprise"]["headers"]

    res = test_client.post(
        "/api/admin/privacy-config/purposes",
        json={
            "purpose_code": "ROGUE_PURPOSE",
            "display_name": "Rogue Purpose",
            "mapping_ttl_seconds": 300,
            "rules": {"PERSON": "ALLOW"},
        },
        headers=ent_headers,
    )
    assert res.status_code == 403


def test_admin_can_update_and_deactivate_purpose(test_client, auth_tokens):
    """Admin updates purpose rules and deactivates it; enterprise no longer sees it in active list."""
    admin_headers = auth_tokens["admin"]["headers"]
    ent_headers = auth_tokens["enterprise"]["headers"]

    purpose_code = f"TEMP_PURPOSE_{uuid.uuid4().hex[:6].upper()}"
    create_payload = {
        "purpose_code": purpose_code,
        "display_name": "Temporary Evaluation",
        "description": "Will be deactivated.",
        "mapping_ttl_seconds": 300,
        "rules": {"PERSON": "TOKENIZE"},
    }
    test_client.post("/api/admin/privacy-config/purposes", json=create_payload, headers=admin_headers)

    # Deactivate purpose
    update_res = test_client.put(
        f"/api/admin/privacy-config/purposes/{purpose_code}",
        json={"is_active": False, "change_summary": "Deactivating temporary purpose"},
        headers=admin_headers,
    )
    assert update_res.status_code == 200
    assert update_res.json()["is_active"] is False

    # Verify enterprise active purposes does not include deactivated purpose
    active_res = test_client.get("/api/documents/purposes", headers=ent_headers)
    active_codes = [p["purpose_code"] for p in active_res.json()]
    assert purpose_code not in active_codes


# ==============================================================================
# 2. CUSTOM ENTITY & REDOS VALIDATION TESTS
# ==============================================================================
def test_safe_regex_validation_and_redos_rejection():
    """Verify regex validator accepts safe patterns and rejects syntax errors & ReDoS risks."""
    # 1. Valid safe pattern
    safe_pattern = r"\bEMP-[0-9]{5}\b"
    compiled = validate_safe_regex(safe_pattern)
    assert compiled.search("EMP-12345") is not None

    # 2. Syntax error
    with pytest.raises(ValueError, match="Invalid regular expression syntax"):
        validate_safe_regex(r"[A-Z0-9-")

    # 3. Catastrophic backtracking nested quantifiers (a+)+
    with pytest.raises(ValueError, match="ReDoS risk"):
        validate_safe_regex(r"^([a-zA-Z0-9]+)+$")


def test_custom_entity_registration_and_detection(test_client, auth_tokens):
    """Admin registers a custom REGEX entity; Presidio detection immediately detects it."""
    admin_headers = auth_tokens["admin"]["headers"]
    unique_suffix = uuid.uuid4().hex[:4].upper()
    entity_type = f"STAFF_CODE_{unique_suffix}"
    prefix = f"SC{unique_suffix[:2]}"

    payload = {
        "entity_type": entity_type,
        "category": "IDENTIFIER",
        "detection_method": "REGEX",
        "pattern_regex": rf"\b{prefix}-[0-9]{{4}}\b",
        "confidence_score": 0.95,
        "change_summary": "Added staff code recognizer",
    }

    res = test_client.post("/api/admin/privacy-config/entities", json=payload, headers=admin_headers)
    assert res.status_code == 201
    assert res.json()["entity_type"] == entity_type

    # Verify Presidio immediately detects this pattern
    presidio_engine = app.state.presidio_engine
    sample_text = f"Authorized officer is marked with {prefix}-9876 in the staff register."
    detected = presidio_engine.detect(sample_text)
    detected_types = [d.entity_type for d in detected]
    assert entity_type in detected_types

    match = next(d for d in detected if d.entity_type == entity_type)
    assert match.value == f"{prefix}-9876"
    assert match.confidence >= 0.90


# ==============================================================================
# 3. VERSION HISTORY & ROLLBACK TESTS
# ==============================================================================
def test_configuration_version_history_and_rollback(test_client, auth_tokens):
    """Verify version snapshots are created and rollback creates a valid new audit version."""
    admin_headers = auth_tokens["admin"]["headers"]

    # 1. Get initial history
    hist_res = test_client.get("/api/admin/privacy-config/history", headers=admin_headers)
    assert hist_res.status_code == 200
    initial_history = hist_res.json()
    assert len(initial_history) >= 1
    base_version_id = initial_history[0]["version_id"]

    # 2. Create a change that generates a new version
    test_purpose = f"VERSION_TEST_{uuid.uuid4().hex[:4].upper()}"
    test_client.post(
        "/api/admin/privacy-config/purposes",
        json={"purpose_code": test_purpose, "display_name": "Test Versioning", "rules": {"PERSON": "MASK"}},
        headers=admin_headers,
    )

    # 3. Verify history length incremented
    hist_res2 = test_client.get("/api/admin/privacy-config/history", headers=admin_headers)
    history2 = hist_res2.json()
    assert len(history2) > len(initial_history)

    # 4. Rollback to base version
    rollback_res = test_client.post(
        f"/api/admin/privacy-config/rollback?version_id={base_version_id}",
        headers=admin_headers,
    )
    assert rollback_res.status_code == 200
    assert "Rolled back" in rollback_res.json()["change_summary"]


# ==============================================================================
# 4. RUN ANALYSIS DIAGNOSTICS TESTS
# ==============================================================================
def test_analysis_diagnostic_on_unapproved_purpose_permission(test_client, auth_tokens):
    """When enterprise has no approved permission for a purpose, analysis returns 403 with diagnostic code."""
    ent_headers = auth_tokens["enterprise"]["headers"]

    # Upload document under KYC purpose (for which enterprise has no approved permissions)
    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("unapproved_test.txt", b"Customer Name: Ramesh Rao\nPAN: ABCDE1234F", "text/plain")},
        data={"purpose": "KYC"},
        headers=ent_headers,
    )
    doc_id = upload_res.json()["document_id"]

    # Attempt to process without approval
    proc_res = test_client.post(
        f"/api/documents/{doc_id}/process",
        json={"purpose": "KYC", "provider": "gemini"},
        headers=ent_headers,
    )
    assert proc_res.status_code == 403
    detail = proc_res.json()["detail"]
    assert "PURPOSE_ACCESS_UNAPPROVED" in detail

    # Verify diagnostic record is persisted in get_document_analysis
    ana_res = test_client.get(f"/api/documents/{doc_id}/analysis", headers=ent_headers)
    assert ana_res.status_code == 200
    data = ana_res.json()
    assert data["status"] == "POLICY_BLOCKED"
    assert data["diagnostic"] is not None
    assert data["diagnostic"]["error_code"] == "PURPOSE_ACCESS_UNAPPROVED"
    assert data["diagnostic"]["stage"] == "POLICY_EVALUATION"
    assert "Administrator approval" in data["diagnostic"]["recommended_action"]


def test_analysis_diagnostic_on_missing_gemini_api_key(test_client, auth_tokens):
    """When Gemini API key is missing, analysis returns 503 with LLM_UNCONFIGURED diagnostic."""
    ent_id = auth_tokens["enterprise"]["id"]
    ent_headers = auth_tokens["enterprise"]["headers"]
    admin_id = auth_tokens["admin"]["id"]

    # Grant enterprise permission for GENERAL purpose
    access_svc = app.state.access_service
    req = access_svc.create_access_request(
        enterprise_id=ent_id,
        purpose="GENERAL",
        requested_entities=["PERSON", "PAN"],
        requested_actions={"PERSON": "TOKENIZE", "PAN": "TOKENIZE"},
        justification="General analysis testing.",
    )
    access_svc.approve_request(
        request_id=req.request_id,
        admin_user_id=admin_id,
        approved_actions={"PERSON": "TOKENIZE", "PAN": "TOKENIZE"},
    )

    upload_res = test_client.post(
        "/api/documents/upload",
        files={"file": ("key_test.txt", b"Customer Name: Ananya Sen\nPAN: ABCDE1234F", "text/plain")},
        data={"purpose": "GENERAL"},
        headers=ent_headers,
    )
    doc_id = upload_res.json()["document_id"]

    # Ensure GEMINI_API_KEY is empty in environment for this call
    with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
        with patch("config.settings.gemini_api_key", ""):
            proc_res = test_client.post(
                f"/api/documents/{doc_id}/process",
                json={"purpose": "GENERAL", "provider": "gemini"},
                headers=ent_headers,
            )

    assert proc_res.status_code == 503
    assert "LLM_UNCONFIGURED" in proc_res.json()["detail"]

    # Verify analysis record contains diagnostic
    ana_res = test_client.get(f"/api/documents/{doc_id}/analysis", headers=ent_headers)
    assert ana_res.status_code == 200
    data = ana_res.json()
    assert data["status"] == "FAILED"
    assert data["diagnostic"]["error_code"] == "LLM_UNCONFIGURED"
    assert data["diagnostic"]["stage"] == "LLM_CONFIGURATION"
    assert "GEMINI_API_KEY" in data["diagnostic"]["recommended_action"]
