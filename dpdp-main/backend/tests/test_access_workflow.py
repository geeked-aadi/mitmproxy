"""Comprehensive tests for M9.2.2 Enterprise Access Request & Admin Approval workflow."""

from pathlib import Path
from unittest.mock import MagicMock

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import pytest

from auth.access_service import SelfApprovalForbiddenError
from auth.dependencies import get_access_service, get_auth_service
from llm.llm_service import LLMService
import main
from main import app
from policy.policy_engine import PolicyEngine
from policy.policy_loader import load_policy_config
from schemas.detection_schema import DetectedEntity
from security.encryption import MappingEncryptor
from security.secure_storage import InMemoryTokenVault
from tokenization.mapping_manager import MappingManager


def _setup_isolated_dbs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AUTH_DB_PATH", str(tmp_path / "auth.db"))
    monkeypatch.setenv("AUDIT_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("JWT_SECRET_KEY", "test-access-workflow-secret-key-32bytes!")


def test_enterprise_access_request_and_admin_approval_workflow(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _setup_isolated_dbs(monkeypatch, tmp_path)

    with TestClient(app) as client:
        auth_svc = get_auth_service()
        auth_svc.provision_admin("admin@gateway.in", "AdminSecret123")

        # 1. Register Enterprise A & Enterprise B -> both start PENDING
        reg_a = client.post(
            "/api/auth/register",
            json={"email": "ent_a@bank.in", "password": "BankPassA123"},
        )
        reg_b = client.post(
            "/api/auth/register",
            json={"email": "ent_b@bank.in", "password": "BankPassB123"},
        )
        assert reg_a.status_code == 201
        assert reg_b.status_code == 201
        ent_a_id = reg_a.json()["user_id"]

        # 1b. Pending enterprise login succeeds
        login_a = client.post(
            "/api/auth/login",
            json={"email": "ent_a@bank.in", "password": "BankPassA123"},
        )
        login_b = client.post(
            "/api/auth/login",
            json={"email": "ent_b@bank.in", "password": "BankPassB123"},
        )
        assert login_a.status_code == 200
        assert login_b.status_code == 200
        token_a = login_a.json()["access_token"]
        token_b = login_b.json()["access_token"]
        headers_a = {"Authorization": f"Bearer {token_a}"}
        headers_b = {"Authorization": f"Bearer {token_b}"}

        # 1c. Unauthenticated processing requests are rejected with 401
        assert client.post("/api/detect", json={"text": "Hello"}).status_code == 401
        assert (
            client.post(
                "/api/tokenize",
                json={"text": "My PAN is ABCDE1234F", "purpose": "LOAN_PROCESSING"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/generate",
                json={"text": "My PAN is ABCDE1234F", "purpose": "LOAN_PROCESSING"},
            ).status_code
            == 401
        )
        assert client.get("/api/audit").status_code == 401

        # 2. Pending enterprise restricted access
        assert client.get("/api/auth/me", headers=headers_a).status_code == 200
        assert client.post("/api/detect", json={"text": "Hello"}, headers=headers_a).status_code == 403
        assert (
            client.post(
                "/api/tokenize",
                json={"text": "My PAN is ABCDE1234F", "purpose": "LOAN_PROCESSING"},
                headers=headers_a,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/generate",
                json={"text": "My PAN is ABCDE1234F", "purpose": "LOAN_PROCESSING"},
                headers=headers_a,
            ).status_code
            == 403
        )
        assert client.get("/api/audit", headers=headers_a).status_code == 403
        assert client.get("/api/admin/enterprises", headers=headers_a).status_code == 403
        assert client.get("/api/admin/access-requests", headers=headers_a).status_code == 403

        # 3. Enterprise access request creation (cannot inject enterprise_id)
        bad_req = client.post(
            "/api/enterprise/access-requests",
            json={
                "enterprise_id": "forged-id",
                "purpose": "LOAN_PROCESSING",
                "requested_entities": ["PERSON", "PAN"],
                "requested_actions": {"PERSON": "TOKENIZE", "PAN": "TOKENIZE"},
                "justification": "Loan underwriting workflow.",
            },
            headers=headers_a,
        )
        assert bad_req.status_code == 422

        req_a1 = client.post(
            "/api/enterprise/access-requests",
            json={
                "purpose": "LOAN_PROCESSING",
                "requested_entities": ["PERSON", "PAN", "LOAN_AMOUNT"],
                "requested_actions": {
                    "PERSON": "TOKENIZE",
                    "PAN": "TOKENIZE",
                    "LOAN_AMOUNT": "ALLOW",
                },
                "justification": "Need loan processing access for KYC and income checks.",
            },
            headers=headers_a,
        )
        assert req_a1.status_code == 201
        req_a1_data = req_a1.json()
        req_a1_id = req_a1_data["request_id"]
        assert req_a1_data["enterprise_id"] == ent_a_id
        assert req_a1_data["status"] == "PENDING"

        req_a2 = client.post(
            "/api/enterprise/access-requests",
            json={
                "purpose": "INSURANCE",
                "requested_entities": ["PERSON"],
                "requested_actions": {"PERSON": "TOKENIZE"},
                "justification": "Insurance policy quote workflow.",
            },
            headers=headers_a,
        )
        assert req_a2.status_code == 201
        req_a2_id = req_a2.json()["request_id"]

        # 4. Enterprise request listing (only sees own requests)
        list_a = client.get("/api/enterprise/access-requests", headers=headers_a)
        assert list_a.status_code == 200
        assert list_a.json()["total"] == 2
        list_b = client.get("/api/enterprise/access-requests", headers=headers_b)
        assert list_b.status_code == 200
        assert list_b.json()["total"] == 0

        # 5. Cross-tenant request access rejection
        cross_get = client.get(
            f"/api/enterprise/access-requests/{req_a1_id}", headers=headers_b
        )
        assert cross_get.status_code == 403

        # 9 & 10. Enterprise cannot access admin APIs or approve its own request
        assert (
            client.post(
                f"/api/admin/access-requests/{req_a1_id}/approve", headers=headers_a
            ).status_code
            == 403
        )

        # Admin login
        adm_login = client.post(
            "/api/auth/login",
            json={"email": "admin@gateway.in", "password": "AdminSecret123"},
        )
        assert adm_login.status_code == 200
        headers_adm = {"Authorization": f"Bearer {adm_login.json()['access_token']}"}

        # 6. Admin listing
        ent_list = client.get("/api/admin/enterprises", headers=headers_adm)
        assert ent_list.status_code == 200
        assert ent_list.json()["total"] == 2

        adm_reqs = client.get("/api/admin/access-requests?status=PENDING", headers=headers_adm)
        assert adm_reqs.status_code == 200
        assert adm_reqs.json()["total"] == 2

        # 7 & 11. Admin approval stores permissions & transitions enterprise to APPROVED
        approve_res = client.post(
            f"/api/admin/access-requests/{req_a1_id}/approve",
            json={
                "approved_actions": {
                    "PERSON": "TOKENIZE",
                    "PAN": "TOKENIZE",
                    "LOAN_AMOUNT": "ALLOW",
                },
                "review_notes": "Approved for loan underwriting.",
            },
            headers=headers_adm,
        )
        assert approve_res.status_code == 200
        app_data = approve_res.json()
        assert app_data["access_request"]["status"] == "APPROVED"
        assert len(app_data["granted_permissions"]) == 3

        # Duplicate / already-reviewed approval returns 409
        dup_approve = client.post(
            f"/api/admin/access-requests/{req_a1_id}/approve",
            headers=headers_adm,
        )
        assert dup_approve.status_code == 409

        # 8. Admin rejection records reason & grants zero permissions
        reject_res = client.post(
            f"/api/admin/access-requests/{req_a2_id}/reject",
            json={"reason": "Insufficient business justification for insurance."},
            headers=headers_adm,
        )
        assert reject_res.status_code == 200
        assert reject_res.json()["access_request"]["status"] == "REJECTED"
        assert reject_res.json()["granted_permissions"] == []

        perms_a = client.get("/api/enterprise/permissions", headers=headers_a).json()
        assert len(perms_a) == 3

        # 12. Unapproved purpose/entity is rejected (default-deny)
        # Enterprise A has LOAN_PROCESSING (PERSON, PAN, LOAN_AMOUNT) ONLY, NOT KYC or EMAIL
        unapproved_purpose = client.post(
            "/api/tokenize",
            json={"text": "My name is Rahul Sharma.", "purpose": "KYC"},
            headers=headers_a,
        )
        assert unapproved_purpose.status_code == 403

        unapproved_entity = client.post(
            "/api/tokenize",
            json={
                "text": "Contact rahul@example.com",
                "purpose": "LOAN_PROCESSING",
            },
            headers=headers_a,
        )
        assert unapproved_entity.status_code == 403

        # Approved entities for LOAN_PROCESSING succeed
        approved_tok = client.post(
            "/api/tokenize",
            json={
                "text": "My name is Rahul Sharma and PAN is ABCDE1234F.",
                "purpose": "LOAN_PROCESSING",
            },
            headers=headers_a,
        )
        assert approved_tok.status_code == 200

        # 15. Audit events recorded for registration, submission, approval, permission, rejection
        events = auth_svc.list_auth_audit_events(target_enterprise_id=ent_a_id)
        event_types = {e["event_type"] for e in events}
        assert {
            "ENTERPRISE_REGISTERED",
            "ACCESS_REQUEST_SUBMITTED",
            "ACCESS_REQUEST_APPROVED",
            "PERMISSION_GRANTED",
            "ACCESS_REQUEST_REJECTED",
        }.issubset(event_types)
        # Never expose passwords or tokens in audit events
        serialized_events = str(events)
        assert "BankPassA123" not in serialized_events
        assert token_a not in serialized_events


def test_self_approval_blocked_in_service(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _setup_isolated_dbs(monkeypatch, tmp_path)
    with TestClient(app) as client:
        reg = client.post(
            "/api/auth/register",
            json={"email": "self@bank.in", "password": "SelfPass123"},
        )
        ent_id = reg.json()["user_id"]
        access_svc = get_access_service()
        req = access_svc.create_access_request(
            enterprise_id=ent_id,
            purpose="GENERAL",
            requested_entities=["PERSON"],
            requested_actions={"PERSON": "TOKENIZE"},
            justification="Self approval test.",
        )
        with pytest.raises(SelfApprovalForbiddenError):
            access_svc.approve_request(request_id=req.request_id, admin_user_id=ent_id)


def test_policy_integration_global_block_raw_pii_and_business_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = load_policy_config()
    entities_cs = [
        DetectedEntity(
            entity_type="AADHAAR",
            text="2345 6789 0123",
            start=0,
            end=14,
            confidence=0.95,
            source="presidio",
        )
    ]

    # 13. Global BLOCK cannot be overridden (CUSTOMER_SUPPORT has AADHAAR=BLOCK)
    engine = PolicyEngine(config=cfg, allow_raw_pii_to_llm=True)
    res_block = engine.evaluate_for_enterprise(
        entities=entities_cs,
        enterprise_permissions={"AADHAAR": "TOKENIZE"},
        purpose="CUSTOMER_SUPPORT",
    )
    assert res_block.blocked is True
    assert "AADHAAR" in res_block.blocked_entity_types

    # 14. Raw PII ALLOW respects ALLOW_RAW_PII_TO_LLM
    entities_loc = [
        DetectedEntity(
            entity_type="LOCATION",
            text="Mumbai",
            start=0,
            end=6,
            confidence=0.9,
            source="gliner",
        ),
        DetectedEntity(
            entity_type="LOAN_AMOUNT",
            text="500000",
            start=10,
            end=16,
            confidence=0.9,
            source="custom",
        ),
    ]
    engine_no_raw = PolicyEngine(config=cfg, allow_raw_pii_to_llm=False)
    res_denied_raw = engine_no_raw.evaluate_for_enterprise(
        entities=entities_loc,
        enterprise_permissions={"LOCATION": "ALLOW", "LOAN_AMOUNT": "ALLOW"},
        purpose="CUSTOMER_SUPPORT",
    )
    assert res_denied_raw.blocked is True
    assert res_denied_raw.policy_actions["LOCATION"] == "BLOCK"
    # Business field LOAN_AMOUNT is explicitly allowed without requiring ALLOW_RAW_PII_TO_LLM
    assert res_denied_raw.policy_actions["LOAN_AMOUNT"] == "ALLOW"

    engine_raw_ok = PolicyEngine(config=cfg, allow_raw_pii_to_llm=True)
    res_raw_ok = engine_raw_ok.evaluate_for_enterprise(
        entities=entities_loc,
        enterprise_permissions={"LOCATION": "ALLOW", "LOAN_AMOUNT": "ALLOW"},
        purpose="CUSTOMER_SUPPORT",
    )
    assert res_raw_ok.blocked is False
    assert res_raw_ok.policy_actions["LOCATION"] == "ALLOW"
    assert res_raw_ok.policy_actions["LOAN_AMOUNT"] == "ALLOW"
    assert res_raw_ok.raw_pii_allowed_entities == ("LOCATION",)


def test_cross_tenant_audit_and_vault_isolation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _setup_isolated_dbs(monkeypatch, tmp_path)

    # Vault cross-tenant isolation
    key = Fernet.generate_key()
    mm = MappingManager(MappingEncryptor(key), InMemoryTokenVault())
    mm.store_mapping("req-1", {"<PERSON_1>": "Rahul"}, enterprise_id="ent-a")
    assert mm.retrieve_mapping("req-1", enterprise_id="ent-a") == {"<PERSON_1>": "Rahul"}
    with pytest.raises(PermissionError):
        mm.retrieve_mapping("req-1", enterprise_id="ent-b")

    # API audit cross-tenant isolation
    with TestClient(app) as client:
        auth_svc = get_auth_service()
        access_svc = get_access_service()
        admin = auth_svc.provision_admin("adm@gw.in", "AdminPass123")

        reg_a = client.post("/api/auth/register", json={"email": "a@gw.in", "password": "PassA1234"})
        reg_b = client.post("/api/auth/register", json={"email": "b@gw.in", "password": "PassB1234"})
        ent_a_id = reg_a.json()["user_id"]
        ent_b_id = reg_b.json()["user_id"]

        req_a = access_svc.create_access_request(
            ent_a_id, "GENERAL", ["PERSON"], {"PERSON": "TOKENIZE"}, "Need PERSON"
        )
        access_svc.approve_request(req_a.request_id, admin.user_id)
        req_b = access_svc.create_access_request(
            ent_b_id, "GENERAL", ["PERSON"], {"PERSON": "TOKENIZE"}, "Need PERSON"
        )
        access_svc.approve_request(req_b.request_id, admin.user_id)

        tok_a = client.post("/api/auth/login", json={"email": "a@gw.in", "password": "PassA1234"}).json()["access_token"]
        tok_b = client.post("/api/auth/login", json={"email": "b@gw.in", "password": "PassB1234"}).json()["access_token"]

        mock_client = MagicMock()
        mock_client.provider_name = "mock"
        mock_client.model_name = "mock-1"
        mock_client.is_configured = True
        mock_client.generate_content = MagicMock(return_value="Hello <PERSON_1>")
        monkeypatch.setattr(
            main,
            "_llm_service",
            LLMService(client=mock_client, audit_store=main._audit_service),
        )

        gen_a = client.post(
            "/api/generate",
            json={"text": "My name is Rahul Sharma.", "purpose": "GENERAL"},
            headers={"Authorization": f"Bearer {tok_a}"},
        )
        assert gen_a.status_code == 200
        req_id_a = gen_a.json()["request_id"]

        # Enterprise A sees its own audit record; Enterprise B gets 0 records and 403 on A's request_id
        audit_a = client.get("/api/audit", headers={"Authorization": f"Bearer {tok_a}"})
        assert audit_a.status_code == 200
        assert audit_a.json()["total_records"] == 1

        audit_b = client.get("/api/audit", headers={"Authorization": f"Bearer {tok_b}"})
        assert audit_b.status_code == 200
        assert audit_b.json()["total_records"] == 0

        cross_audit = client.get(
            f"/api/audit/{req_id_a}", headers={"Authorization": f"Bearer {tok_b}"}
        )
        assert cross_audit.status_code == 403
