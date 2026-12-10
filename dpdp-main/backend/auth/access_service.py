"""Service layer for Enterprise Access Requests and Admin Permission Approvals."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sqlite3
from typing import Dict, List, Optional, Tuple, Union
import uuid

from auth.auth_service import AuthService
from auth.database import get_auth_connection, init_auth_db

logger = logging.getLogger("privacy_gateway.access")


class AccessRequestNotFoundError(LookupError):
    """Raised when an access_request_id does not exist."""


class AccessRequestConflictError(ValueError):
    """Raised on duplicate/conflicting approvals or already-reviewed requests."""


class SelfApprovalForbiddenError(PermissionError):
    """Raised if an actor attempts to approve their own access request."""


@dataclass(frozen=True)
class AccessRequestRecord:
    """Stored enterprise access request."""

    request_id: str
    enterprise_id: str
    purpose: str
    requested_entities: Tuple[str, ...]
    requested_actions: Dict[str, str]
    justification: str
    status: str
    reviewed_by: Optional[str]
    review_notes: Optional[str]
    reviewed_at: Optional[str]
    created_at: str


@dataclass(frozen=True)
class EnterprisePermissionRecord:
    """Stored tenant-scoped permission record."""

    permission_id: str
    enterprise_id: str
    purpose: str
    entity_type: str
    permitted_action: str
    granted_by: str
    granted_at: str
    permission_status: str
    source_request_id: Optional[str]


class AccessControlService:
    """Manages enterprise access requests, admin approvals/rejections, and tenant permissions."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        self.db_path = init_auth_db(db_path)

    @staticmethod
    def _row_to_request(row: sqlite3.Row) -> AccessRequestRecord:
        entities = json.loads(row["requested_entities"]) if row["requested_entities"] else []
        actions = json.loads(row["requested_actions"]) if row["requested_actions"] else {}
        return AccessRequestRecord(
            request_id=str(row["request_id"]),
            enterprise_id=str(row["enterprise_id"]),
            purpose=str(row["purpose"]),
            requested_entities=tuple(str(e) for e in entities),
            requested_actions={str(k): str(v) for k, v in actions.items()},
            justification=str(row["justification"]),
            status=str(row["status"]),
            reviewed_by=str(row["reviewed_by"]) if row["reviewed_by"] is not None else None,
            review_notes=str(row["review_notes"]) if row["review_notes"] is not None else None,
            reviewed_at=str(row["reviewed_at"]) if row["reviewed_at"] is not None else None,
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _row_to_permission(row: sqlite3.Row) -> EnterprisePermissionRecord:
        return EnterprisePermissionRecord(
            permission_id=str(row["permission_id"]),
            enterprise_id=str(row["enterprise_id"]),
            purpose=str(row["purpose"]),
            entity_type=str(row["entity_type"]),
            permitted_action=str(row["permitted_action"]),
            granted_by=str(row["granted_by"]),
            granted_at=str(row["granted_at"]),
            permission_status=str(row["permission_status"]),
            source_request_id=(
                str(row["source_request_id"]) if row["source_request_id"] is not None else None
            ),
        )

    def create_access_request(
        self,
        enterprise_id: str,
        purpose: str,
        requested_entities: List[str],
        requested_actions: Dict[str, str],
        justification: str,
    ) -> AccessRequestRecord:
        """Create a new PENDING access request bound to the authenticated enterprise_id."""
        request_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        entities_json = json.dumps(requested_entities, separators=(",", ":"))
        actions_json = json.dumps(requested_actions, separators=(",", ":"))

        conn = get_auth_connection(self.db_path)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO access_requests (
                        request_id, enterprise_id, purpose, requested_entities,
                        requested_actions, justification, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?);
                    """,
                    (
                        request_id,
                        enterprise_id,
                        purpose,
                        entities_json,
                        actions_json,
                        justification,
                        now,
                    ),
                )
                AuthService._insert_audit_event_tx(
                    conn=conn,
                    event_type="ACCESS_REQUEST_SUBMITTED",
                    actor_id=enterprise_id,
                    actor_role="ENTERPRISE",
                    target_enterprise_id=enterprise_id,
                    target_request_id=request_id,
                    details={
                        "purpose": purpose,
                        "requested_entities": requested_entities,
                        "requested_actions": requested_actions,
                    },
                )
                row = conn.execute(
                    "SELECT * FROM access_requests WHERE request_id = ?;",
                    (request_id,),
                ).fetchone()
        finally:
            conn.close()

        logger.info(
            "Access request submitted | request_id=%s | enterprise_id=%s | purpose=%s",
            request_id,
            enterprise_id,
            purpose,
        )
        return self._row_to_request(row)

    def list_enterprise_requests(self, enterprise_id: str) -> List[AccessRequestRecord]:
        """Return access requests belonging strictly to enterprise_id."""
        conn = get_auth_connection(self.db_path)
        try:
            rows = conn.execute(
                """
                SELECT * FROM access_requests
                WHERE enterprise_id = ?
                ORDER BY created_at DESC;
                """,
                (enterprise_id,),
            ).fetchall()
            return [self._row_to_request(row) for row in rows]
        finally:
            conn.close()

    def list_all_requests(
        self, status_filter: Optional[str] = None
    ) -> List[AccessRequestRecord]:
        """Admin view: return all access requests, optionally filtered by status."""
        conn = get_auth_connection(self.db_path)
        try:
            if status_filter is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM access_requests
                    WHERE status = ?
                    ORDER BY created_at DESC;
                    """,
                    (status_filter,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM access_requests ORDER BY created_at DESC;"
                ).fetchall()
            return [self._row_to_request(row) for row in rows]
        finally:
            conn.close()

    def get_request_by_id(self, request_id: str) -> Optional[AccessRequestRecord]:
        """Fetch a single access request by ID."""
        conn = get_auth_connection(self.db_path)
        try:
            row = conn.execute(
                "SELECT * FROM access_requests WHERE request_id = ?;",
                (request_id,),
            ).fetchone()
            return self._row_to_request(row) if row is not None else None
        finally:
            conn.close()

    def approve_request(
        self,
        request_id: str,
        admin_user_id: str,
        approved_actions: Optional[Dict[str, str]] = None,
        review_notes: Optional[str] = None,
    ) -> Tuple[AccessRequestRecord, List[EnterprisePermissionRecord]]:
        """Atomically approve an access request and grant tenant-scoped permissions."""
        now = datetime.now(timezone.utc).isoformat()
        conn = get_auth_connection(self.db_path)
        try:
            with conn:
                row = conn.execute(
                    "SELECT * FROM access_requests WHERE request_id = ?;",
                    (request_id,),
                ).fetchone()
                if row is None:
                    raise AccessRequestNotFoundError(f"Access request '{request_id}' not found.")

                req = self._row_to_request(row)
                if req.enterprise_id == admin_user_id:
                    raise SelfApprovalForbiddenError("Users cannot approve their own access requests.")

                if req.status != "PENDING":
                    raise AccessRequestConflictError(
                        f"Access request '{request_id}' is already '{req.status}'."
                    )

                actions_to_grant = (
                    dict(approved_actions)
                    if approved_actions is not None
                    else dict(req.requested_actions)
                )
                requested_set = set(req.requested_entities)
                extra_entities = set(actions_to_grant.keys()) - requested_set
                if extra_entities:
                    raise ValueError(
                        f"Cannot approve unrequested entity type(s): {', '.join(sorted(extra_entities))}."
                    )

                # Prevent duplicate or conflicting active permissions for (enterprise_id, purpose, entity_type)
                existing_rows = conn.execute(
                    """
                    SELECT entity_type, permitted_action FROM enterprise_permissions
                    WHERE enterprise_id = ? AND purpose = ? AND permission_status = 'ACTIVE';
                    """,
                    (req.enterprise_id, req.purpose),
                ).fetchall()
                existing_map = {
                    str(r["entity_type"]): str(r["permitted_action"]) for r in existing_rows
                }
                conflicts = [
                    etype for etype in actions_to_grant if etype in existing_map
                ]
                if conflicts:
                    raise AccessRequestConflictError(
                        "Active permission already exists for "
                        f"purpose='{req.purpose}' entity_type(s): {', '.join(sorted(conflicts))}."
                    )

                cur = conn.execute(
                    """
                    UPDATE access_requests
                    SET status = 'APPROVED',
                        reviewed_by = ?,
                        review_notes = ?,
                        reviewed_at = ?
                    WHERE request_id = ? AND status = 'PENDING';
                    """,
                    (admin_user_id, review_notes, now, request_id),
                )
                if cur.rowcount != 1:
                    raise AccessRequestConflictError(
                        f"Access request '{request_id}' could not be transitioned from PENDING."
                    )

                # Transition PENDING enterprise account to APPROVED so granted permissions can be used
                conn.execute(
                    """
                    UPDATE users
                    SET account_status = 'APPROVED'
                    WHERE user_id = ? AND role = 'ENTERPRISE' AND account_status = 'PENDING';
                    """,
                    (req.enterprise_id,),
                )

                granted_records: List[EnterprisePermissionRecord] = []
                for etype, action in actions_to_grant.items():
                    perm_id = str(uuid.uuid4())
                    conn.execute(
                        """
                        INSERT INTO enterprise_permissions (
                            permission_id, enterprise_id, purpose, entity_type,
                            permitted_action, granted_by, granted_at,
                            permission_status, source_request_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?);
                        """,
                        (
                            perm_id,
                            req.enterprise_id,
                            req.purpose,
                            etype,
                            action,
                            admin_user_id,
                            now,
                            request_id,
                        ),
                    )
                    granted_records.append(
                        EnterprisePermissionRecord(
                            permission_id=perm_id,
                            enterprise_id=req.enterprise_id,
                            purpose=req.purpose,
                            entity_type=etype,
                            permitted_action=action,
                            granted_by=admin_user_id,
                            granted_at=now,
                            permission_status="ACTIVE",
                            source_request_id=request_id,
                        )
                    )

                AuthService._insert_audit_event_tx(
                    conn=conn,
                    event_type="ACCESS_REQUEST_APPROVED",
                    actor_id=admin_user_id,
                    actor_role="ADMIN",
                    target_enterprise_id=req.enterprise_id,
                    target_request_id=request_id,
                    details={
                        "purpose": req.purpose,
                        "approved_actions": actions_to_grant,
                    },
                )
                AuthService._insert_audit_event_tx(
                    conn=conn,
                    event_type="PERMISSION_GRANTED",
                    actor_id=admin_user_id,
                    actor_role="ADMIN",
                    target_enterprise_id=req.enterprise_id,
                    target_request_id=request_id,
                    details={
                        "purpose": req.purpose,
                        "permission_ids": [p.permission_id for p in granted_records],
                        "entities": actions_to_grant,
                    },
                )

                updated_row = conn.execute(
                    "SELECT * FROM access_requests WHERE request_id = ?;",
                    (request_id,),
                ).fetchone()
        finally:
            conn.close()

        logger.info(
            "Access request approved | request_id=%s | enterprise_id=%s | admin_id=%s | granted_count=%d",
            request_id,
            req.enterprise_id,
            admin_user_id,
            len(granted_records),
        )
        return self._row_to_request(updated_row), granted_records

    def reject_request(
        self,
        request_id: str,
        admin_user_id: str,
        reason: str,
    ) -> AccessRequestRecord:
        """Atomically reject a PENDING access request without granting any permissions."""
        now = datetime.now(timezone.utc).isoformat()
        conn = get_auth_connection(self.db_path)
        try:
            with conn:
                row = conn.execute(
                    "SELECT * FROM access_requests WHERE request_id = ?;",
                    (request_id,),
                ).fetchone()
                if row is None:
                    raise AccessRequestNotFoundError(f"Access request '{request_id}' not found.")

                req = self._row_to_request(row)
                if req.enterprise_id == admin_user_id:
                    raise SelfApprovalForbiddenError("Users cannot reject their own access requests.")

                if req.status != "PENDING":
                    raise AccessRequestConflictError(
                        f"Access request '{request_id}' is already '{req.status}'."
                    )

                cur = conn.execute(
                    """
                    UPDATE access_requests
                    SET status = 'REJECTED',
                        reviewed_by = ?,
                        review_notes = ?,
                        reviewed_at = ?
                    WHERE request_id = ? AND status = 'PENDING';
                    """,
                    (admin_user_id, reason, now, request_id),
                )
                if cur.rowcount != 1:
                    raise AccessRequestConflictError(
                        f"Access request '{request_id}' could not be transitioned from PENDING."
                    )

                AuthService._insert_audit_event_tx(
                    conn=conn,
                    event_type="ACCESS_REQUEST_REJECTED",
                    actor_id=admin_user_id,
                    actor_role="ADMIN",
                    target_enterprise_id=req.enterprise_id,
                    target_request_id=request_id,
                    details={"purpose": req.purpose, "reason": reason},
                )

                updated_row = conn.execute(
                    "SELECT * FROM access_requests WHERE request_id = ?;",
                    (request_id,),
                ).fetchone()
        finally:
            conn.close()

        logger.info(
            "Access request rejected | request_id=%s | enterprise_id=%s | admin_id=%s",
            request_id,
            req.enterprise_id,
            admin_user_id,
        )
        return self._row_to_request(updated_row)

    def get_active_permissions(self, enterprise_id: str) -> List[EnterprisePermissionRecord]:
        """Return all ACTIVE permissions for a given enterprise."""
        conn = get_auth_connection(self.db_path)
        try:
            rows = conn.execute(
                """
                SELECT * FROM enterprise_permissions
                WHERE enterprise_id = ? AND permission_status = 'ACTIVE'
                ORDER BY granted_at DESC;
                """,
                (enterprise_id,),
            ).fetchall()
            return [self._row_to_permission(row) for row in rows]
        finally:
            conn.close()

    def get_active_permissions_map(
        self, enterprise_id: str, purpose: str
    ) -> Dict[str, str]:
        """Return {entity_type: permitted_action} for an enterprise and purpose."""
        conn = get_auth_connection(self.db_path)
        try:
            rows = conn.execute(
                """
                SELECT entity_type, permitted_action FROM enterprise_permissions
                WHERE enterprise_id = ? AND purpose = ? AND permission_status = 'ACTIVE';
                """,
                (enterprise_id, purpose.strip().upper()),
            ).fetchall()
            return {str(r["entity_type"]): str(r["permitted_action"]) for r in rows}
        finally:
            conn.close()

    def count_active_permissions_by_enterprise(self) -> Dict[str, int]:
        """Return {enterprise_id: active_permission_count} for admin enterprise listing."""
        conn = get_auth_connection(self.db_path)
        try:
            rows = conn.execute(
                """
                SELECT enterprise_id, COUNT(*) AS cnt
                FROM enterprise_permissions
                WHERE permission_status = 'ACTIVE'
                GROUP BY enterprise_id;
                """
            ).fetchall()
            return {str(r["enterprise_id"]): int(r["cnt"]) for r in rows}
        finally:
            conn.close()
