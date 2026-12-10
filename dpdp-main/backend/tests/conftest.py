"""Shared pytest fixtures for Privacy Gateway tests."""

import os
import secrets
import tempfile
import uuid

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import pytest

from auth.dependencies import get_auth_service
from detection.gliner_engine import GLiNERDetectionEngine
from detection.presidio_engine import PresidioDetectionEngine

# Provide ephemeral test keys and temp DBs for API test sessions if not supplied
os.environ.setdefault("TOKEN_VAULT_KEY", Fernet.generate_key().decode("utf-8"))
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(48))
os.environ.setdefault(
    "AUDIT_DB_PATH",
    os.path.join(tempfile.gettempdir(), "privacy_gateway_pytest_audit.db"),
)
os.environ.setdefault(
    "AUTH_DB_PATH",
    os.path.join(tempfile.gettempdir(), "privacy_gateway_pytest_auth.db"),
)


@pytest.fixture(scope="session")
def engine() -> PresidioDetectionEngine:
    """Initialize PresidioDetectionEngine once per test session."""
    return PresidioDetectionEngine()


@pytest.fixture(scope="session")
def gliner_engine() -> GLiNERDetectionEngine:
    """Initialize GLiNERDetectionEngine once per test session using local cached weights."""
    return GLiNERDetectionEngine()


def authenticate_test_client(client: TestClient, role: str = "ADMIN") -> dict[str, str]:
    """Provision a test user via AuthService, log in, and set Authorization header on client."""
    auth_svc = get_auth_service()
    email = f"pytest_{uuid.uuid4().hex[:10]}@test.local"
    password = "TestPassword#123"
    if role == "ADMIN":
        auth_svc.provision_admin(email, password)
    else:
        user = auth_svc.register_enterprise(email, password)
        auth_svc.set_account_status(user.user_id, "APPROVED")
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    client.headers.update(headers)
    return headers
