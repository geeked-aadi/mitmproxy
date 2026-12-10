"""Authentication service and parameterized SQLite user repository (M9.2.1)."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Tuple, Union
import uuid

from auth.database import get_auth_connection, init_auth_db
from auth.jwt_handler import JWTHandler
from auth.password_utils import hash_password, verify_password

logger = logging.getLogger("privacy_gateway.auth")

_DUMMY_HASH = hash_password("DummyCheck#12345")


class DuplicateEmailError(ValueError):
    """Raised when attempting to register an email that already exists."""


class InvalidCredentialsError(PermissionError):
    """Raised on invalid email or password without revealing account existence."""


class AccountNotEligibleError(PermissionError):
    """Raised when account status is PENDING, REJECTED, or DISABLED."""


@dataclass(frozen=True)
class UserRecord:
    """Internal user record (never serialize password_hash into API responses)."""

    user_id: str
    email: str
    password_hash: str
    role: str
    account_status: str
    created_at: str


class AuthService:
    """Manages enterprise registration, admin CLI provisioning, and JWT login."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        jwt_handler: Optional[JWTHandler] = None,
    ) -> None:
        self.db_path = init_auth_db(db_path)
        self._jwt_handler = jwt_handler

    @property
    def jwt_handler(self) -> JWTHandler:
        if self._jwt_handler is None:
            self._jwt_handler = JWTHandler()
        return self._jwt_handler

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            user_id=str(row["user_id"]),
            email=str(row["email"]),
            password_hash=str(row["password_hash"]),
            role=str(row["role"]),
            account_status=str(row["account_status"]),
            created_at=str(row["created_at"]),
        )

    def _insert_user(
        self,
        email: str,
        password: str,
        role: str,
        account_status: str,
    ) -> UserRecord:
        normalized_email = email.strip().lower()
        pw_hash = hash_password(password)
        user = UserRecord(
            user_id=str(uuid.uuid4()),
            email=normalized_email,
            password_hash=pw_hash,
            role=role,
            account_status=account_status,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        sql = """
        INSERT INTO users (user_id, email, password_hash, role, account_status, created_at)
        VALUES (?, ?, ?, ?, ?, ?);
        """
        conn = get_auth_connection(self.db_path)
        try:
            with conn:
                conn.execute(
                    sql,
                    (
                        user.user_id,
                        user.email,
                        user.password_hash,
                        user.role,
                        user.account_status,
                        user.created_at,
                    ),
                )
                if role == "ENTERPRISE":
                    self._insert_audit_event_tx(
                        conn=conn,
                        event_type="ENTERPRISE_REGISTERED",
                        actor_id=user.user_id,
                        actor_role=role,
                        target_enterprise_id=user.user_id,
                        target_request_id=None,
                        details={"account_status": account_status},
                    )
        except sqlite3.IntegrityError as exc:
            raise DuplicateEmailError("An account with this email already exists.") from exc
        finally:
            conn.close()

        logger.info("User account created | user_id=%s | role=%s | status=%s", user.user_id, role, account_status)
        return user

    @staticmethod
    def _insert_audit_event_tx(
        conn: sqlite3.Connection,
        event_type: str,
        actor_id: Optional[str],
        actor_role: Optional[str],
        target_enterprise_id: Optional[str],
        target_request_id: Optional[str],
        details: Dict[str, Any],
    ) -> None:
        conn.execute(
            """
            INSERT INTO auth_audit_events (
                event_id, event_type, actor_id, actor_role,
                target_enterprise_id, target_request_id, details, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                str(uuid.uuid4()),
                event_type,
                actor_id,
                actor_role,
                target_enterprise_id,
                target_request_id,
                json.dumps(details, separators=(",", ":")),
                datetime.now(timezone.utc).isoformat(),
            ),
        )

    def register_enterprise(self, email: str, password: str) -> UserRecord:
        """Public registration: strictly creates ENTERPRISE accounts in PENDING status."""
        return self._insert_user(
            email=email,
            password=password,
            role="ENTERPRISE",
            account_status="PENDING",
        )

    def provision_admin(self, email: str, password: str) -> UserRecord:
        """Controlled local CLI/bootstrap provisioning for ADMIN accounts only."""
        return self._insert_user(
            email=email,
            password=password,
            role="ADMIN",
            account_status="APPROVED",
        )

    def get_user_by_email(self, email: str) -> Optional[UserRecord]:
        normalized = email.strip().lower()
        conn = get_auth_connection(self.db_path)
        try:
            row = conn.execute("SELECT * FROM users WHERE email = ?;", (normalized,)).fetchone()
            return self._row_to_user(row) if row is not None else None
        finally:
            conn.close()

    def get_user_by_id(self, user_id: str) -> Optional[UserRecord]:
        conn = get_auth_connection(self.db_path)
        try:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?;", (user_id,)).fetchone()
            return self._row_to_user(row) if row is not None else None
        finally:
            conn.close()

    def authenticate(self, email: str, password: str) -> Tuple[UserRecord, str, int]:
        """Validate credentials and account eligibility, returning (user, token, expires_in)."""
        user = self.get_user_by_email(email)
        if user is None:
            # Constant-work dummy check prevents timing-based account enumeration
            verify_password(password, _DUMMY_HASH)
            raise InvalidCredentialsError("Invalid email or password.")

        if not verify_password(password, user.password_hash):
            raise InvalidCredentialsError("Invalid email or password.")

        if user.account_status not in ("PENDING", "APPROVED"):
            logger.warning(
                "Login rejected for ineligible account | user_id=%s | status=%s",
                user.user_id,
                user.account_status,
            )
            raise AccountNotEligibleError(
                f"Account is '{user.account_status}' and cannot access protected resources."
            )

        token = self.jwt_handler.create_access_token(
            user_id=user.user_id,
            email=user.email,
            role=user.role,
        )
        expires_in = self.jwt_handler.expire_minutes * 60
        logger.info("User authenticated | user_id=%s | role=%s | status=%s", user.user_id, user.role, user.account_status)
        return user, token, expires_in

    def set_account_status(self, user_id: str, account_status: str) -> bool:
        """Internal administrative status update helper."""
        if account_status not in ("PENDING", "APPROVED", "REJECTED", "DISABLED"):
            raise ValueError("Unsupported account status.")
        conn = get_auth_connection(self.db_path)
        try:
            with conn:
                cur = conn.execute(
                    "UPDATE users SET account_status = ? WHERE user_id = ?;",
                    (account_status, user_id),
                )
                return cur.rowcount > 0
        finally:
            conn.close()

    def list_enterprises(self) -> List[UserRecord]:
        """List all registered ENTERPRISE accounts (ordered newest first)."""
        conn = get_auth_connection(self.db_path)
        try:
            rows = conn.execute(
                "SELECT * FROM users WHERE role = 'ENTERPRISE' ORDER BY created_at DESC;"
            ).fetchall()
            return [self._row_to_user(row) for row in rows]
        finally:
            conn.close()

    def list_auth_audit_events(
        self,
        target_enterprise_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List governance audit events (for admin inspection and verification)."""
        conn = get_auth_connection(self.db_path)
        try:
            if target_enterprise_id is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM auth_audit_events
                    WHERE target_enterprise_id = ?
                    ORDER BY created_at DESC
                    LIMIT ?;
                    """,
                    (target_enterprise_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM auth_audit_events
                    ORDER BY created_at DESC
                    LIMIT ?;
                    """,
                    (limit,),
                ).fetchall()
            return [
                {
                    "event_id": str(row["event_id"]),
                    "event_type": str(row["event_type"]),
                    "actor_id": row["actor_id"],
                    "actor_role": row["actor_role"],
                    "target_enterprise_id": row["target_enterprise_id"],
                    "target_request_id": row["target_request_id"],
                    "details": json.loads(row["details"]) if row["details"] else {},
                    "created_at": str(row["created_at"]),
                }
                for row in rows
            ]
        finally:
            conn.close()
