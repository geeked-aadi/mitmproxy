"""Comprehensive unit and API tests for M9.2.1 Secure Authentication Foundation."""

from pathlib import Path
import secrets

from fastapi import Depends
from fastapi.testclient import TestClient
import jwt
import pytest

from auth.auth_service import AuthService, DuplicateEmailError
from auth.dependencies import get_auth_service, require_admin, require_enterprise
from auth.jwt_handler import JWTConfigurationError, JWTHandler, JWTValidationError
from auth.password_utils import hash_password, verify_password
from auth.provision_admin import main as provision_admin_main
from main import app


def test_password_hashing_salted_pbkdf2_and_verification() -> None:
    h1 = hash_password("StrongPass123")
    h2 = hash_password("StrongPass123")

    assert h1.startswith("pbkdf2_sha256$600000$")
    assert h1 != h2  # unique per-password salt
    assert verify_password("StrongPass123", h1) is True
    assert verify_password("WrongPass123", h1) is False

    with pytest.raises(ValueError):
        hash_password("weak")


def test_jwt_handler_signing_expiration_malformed_and_key_separation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = secrets.token_urlsafe(48)
    handler = JWTHandler(secret_key=secret, algorithm="HS256", expire_minutes=30)

    token = handler.create_access_token("u-1", "corp@example.com", "ENTERPRISE")
    claims = handler.decode_access_token(token)
    assert claims["sub"] == "u-1"
    assert claims["role"] == "ENTERPRISE"

    # Expired token
    expired_handler = JWTHandler(secret_key=secret, algorithm="HS256", expire_minutes=-1)
    expired_token = expired_handler.create_access_token("u-1", "corp@example.com", "ENTERPRISE")
    with pytest.raises(JWTValidationError):
        handler.decode_access_token(expired_token)

    # Malformed token
    with pytest.raises(JWTValidationError):
        handler.decode_access_token("not.a.jwt")

    # Wrong secret
    other_handler = JWTHandler(secret_key=secrets.token_urlsafe(48), algorithm="HS256")
    with pytest.raises(JWTValidationError):
        other_handler.decode_access_token(token)

    # Unsupported algorithm ('none')
    unsigned = jwt.encode({"sub": "u-1", "role": "ADMIN"}, key="", algorithm="none")
    with pytest.raises(JWTValidationError):
        handler.decode_access_token(unsigned)

    # Reject reusing TOKEN_VAULT_KEY
    monkeypatch.setenv("TOKEN_VAULT_KEY", secret)
    with pytest.raises(JWTConfigurationError):
        JWTHandler(secret_key=secret)


def test_auth_database_persistence_and_admin_provisioning(tmp_path: Path) -> None:
    db_file = tmp_path / "auth_persist.db"
    s1 = AuthService(db_path=db_file)
    admin = s1.provision_admin("admin@gateway.local", "AdminPass123")
    assert admin.role == "ADMIN"
    assert admin.account_status == "APPROVED"

    with pytest.raises(DuplicateEmailError):
        s1.provision_admin("admin@gateway.local", "AdminPass123")

    # New instance simulates server restart
    s2 = AuthService(db_path=db_file)
    loaded = s2.get_user_by_email("ADMIN@GATEWAY.LOCAL")
    assert loaded is not None
    assert loaded.user_id == admin.user_id


def test_auth_api_register_login_me_and_rbac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "auth_api.db"
    monkeypatch.setenv("AUTH_DB_PATH", str(db_file))
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))

    # Add temporary RBAC test routes on app for role verification
    @app.get("/api/auth/_test_admin_only")
    def _admin_only(user=Depends(require_admin)):
        return {"user_id": user.user_id, "role": user.role}

    @app.get("/api/auth/_test_enterprise_only")
    def _ent_only(user=Depends(require_enterprise)):
        return {"user_id": user.user_id, "role": user.role}

    with TestClient(app) as client:
        # 1. Public enterprise registration -> ENTERPRISE + PENDING
        reg = client.post(
            "/api/auth/register",
            json={"email": "corp@acme.in", "password": "EnterprisePass123"},
        )
        assert reg.status_code == 201
        reg_data = reg.json()
        assert reg_data["role"] == "ENTERPRISE"
        assert reg_data["account_status"] == "PENDING"
        assert "password" not in reg.text
        assert "password_hash" not in reg.text

        # 2. Duplicate email rejection
        dup = client.post(
            "/api/auth/register",
            json={"email": "corp@acme.in", "password": "EnterprisePass123"},
        )
        assert dup.status_code == 409

        # 3. Admin registration prevention (extra field role='ADMIN' forbidden)
        adm_attempt = client.post(
            "/api/auth/register",
            json={"email": "hacker@acme.in", "password": "EnterprisePass123", "role": "ADMIN"},
        )
        assert adm_attempt.status_code == 422

        # 4. Pending account login succeeds with restricted permissions (M9.2.2)
        pending_login = client.post(
            "/api/auth/login",
            json={"email": "corp@acme.in", "password": "EnterprisePass123"},
        )
        assert pending_login.status_code == 200
        pending_token = pending_login.json()["access_token"]
        assert (
            client.get(
                "/api/auth/me",
                headers={"Authorization": f"Bearer {pending_token}"},
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/auth/_test_enterprise_only",
                headers={"Authorization": f"Bearer {pending_token}"},
            ).status_code
            == 403
        )

        # 5. Unknown email & wrong password return identical 401 (no account enumeration)
        bad_email = client.post(
            "/api/auth/login",
            json={"email": "nobody@acme.in", "password": "EnterprisePass123"},
        )
        bad_pw = client.post(
            "/api/auth/login",
            json={"email": "corp@acme.in", "password": "WrongPassword99"},
        )
        assert bad_email.status_code == 401
        assert bad_pw.status_code == 401
        assert bad_email.json()["detail"] == bad_pw.json()["detail"]

        # 6. Approve enterprise account & provision admin via AuthService
        svc = get_auth_service()
        assert svc.set_account_status(reg_data["user_id"], "APPROVED") is True
        svc.provision_admin("rootadmin@acme.in", "RootAdminPass123")

        # 7. Successful enterprise login + /api/auth/me
        ent_login = client.post(
            "/api/auth/login",
            json={"email": "corp@acme.in", "password": "EnterprisePass123"},
        )
        assert ent_login.status_code == 200
        ent_token = ent_login.json()["access_token"]

        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {ent_token}"})
        assert me.status_code == 200
        assert me.json()["email"] == "corp@acme.in"
        assert "password_hash" not in me.text

        # 8. Missing / invalid / malformed token on /api/auth/me
        assert client.get("/api/auth/me").status_code == 401
        assert client.get("/api/auth/me", headers={"Authorization": "Bearer invalid.token"}).status_code == 401

        # 9. Role authorization: ENTERPRISE cannot access admin route; ADMIN cannot access enterprise route
        assert client.get("/api/auth/_test_enterprise_only", headers={"Authorization": f"Bearer {ent_token}"}).status_code == 200
        assert client.get("/api/auth/_test_admin_only", headers={"Authorization": f"Bearer {ent_token}"}).status_code == 403

        adm_login = client.post(
            "/api/auth/login",
            json={"email": "rootadmin@acme.in", "password": "RootAdminPass123"},
        )
        assert adm_login.status_code == 200
        adm_token = adm_login.json()["access_token"]
        assert client.get("/api/auth/_test_admin_only", headers={"Authorization": f"Bearer {adm_token}"}).status_code == 200
        assert client.get("/api/auth/_test_enterprise_only", headers={"Authorization": f"Bearer {adm_token}"}).status_code == 403

        # 10. Disabled account rejection (both existing token and new login)
        assert svc.set_account_status(reg_data["user_id"], "DISABLED") is True
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {ent_token}"}).status_code == 403
        assert client.post("/api/auth/login", json={"email": "corp@acme.in", "password": "EnterprisePass123"}).status_code == 403


def test_interactive_admin_provisioning_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_file = tmp_path / "cli_admin.db"
    monkeypatch.setenv("AUTH_DB_PATH", str(db_file))
    monkeypatch.setattr("sys.argv", ["auth.provision_admin"])

    # 1. Mismatched password confirmation rejected
    monkeypatch.setattr("builtins.input", lambda _prompt: "admin@cli.local")
    passwords_mismatch = iter(["StrongAdmin123", "DifferentAdmin123"])
    monkeypatch.setattr("auth.provision_admin.getpass.getpass", lambda _prompt: next(passwords_mismatch))
    assert provision_admin_main() == 1
    captured_err = capsys.readouterr().err
    assert "do not match" in captured_err
    assert "StrongAdmin123" not in captured_err

    # 2. Successful interactive provisioning
    passwords_ok = iter(["StrongAdmin123", "StrongAdmin123"])
    monkeypatch.setattr("auth.provision_admin.getpass.getpass", lambda _prompt: next(passwords_ok))
    assert provision_admin_main() == 0
    captured_out = capsys.readouterr().out
    assert "Provisioned ADMIN account" in captured_out
    assert "StrongAdmin123" not in captured_out

    # 3. Duplicate admin rejected
    passwords_dup = iter(["StrongAdmin123", "StrongAdmin123"])
    monkeypatch.setattr("auth.provision_admin.getpass.getpass", lambda _prompt: next(passwords_dup))
    assert provision_admin_main() == 1

    # 4. Command-line arguments rejected
    monkeypatch.setattr("sys.argv", ["auth.provision_admin", "--password", "StrongAdmin123"])
    assert provision_admin_main() == 1


def test_openapi_bearer_auth_scheme_and_public_endpoints() -> None:
    with TestClient(app) as client:
        spec = client.get("/openapi.json").json()

    schemes = spec.get("components", {}).get("securitySchemes", {})
    assert "BearerAuth" in schemes
    assert schemes["BearerAuth"]["type"] == "http"
    assert schemes["BearerAuth"]["scheme"] == "bearer"
    assert schemes["BearerAuth"]["bearerFormat"] == "JWT"

    # Protected /api/auth/me declares BearerAuth; public /login and /register do not
    assert spec["paths"]["/api/auth/me"]["get"].get("security") == [{"BearerAuth": []}]
    assert spec["paths"]["/api/auth/login"]["post"].get("security") is None
    assert spec["paths"]["/api/auth/register"]["post"].get("security") is None
