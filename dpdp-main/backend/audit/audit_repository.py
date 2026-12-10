"""Parameterized SQLite repository for privacy-safe outbound audit records."""

from dataclasses import dataclass, field
import json
import logging
from pathlib import Path
import sqlite3
from typing import Dict, List, Optional

from audit.database import get_connection

logger = logging.getLogger("privacy_gateway.audit_repo")


class AuditDatabaseError(RuntimeError):
    """Raised on SQLite persistence errors without exposing SQL parameters or prompts."""


@dataclass(frozen=True)
class AuditRecord:
    """Sanitized audit record persisted in SQLite (never contains original PII or secrets)."""

    audit_id: str
    request_id: str
    timestamp: str
    provider: str
    model: str
    sanitized_prompt: str
    llm_status: str
    reinsertion_status: str
    restored_entity_count: int
    privacy_status: str
    processing_latency_ms: float
    policy_version: str = "2026.11.1"
    policy_purpose: str = "GENERAL"
    policy_decision: str = "TOKENIZE"
    policy_actions: Dict[str, str] = field(default_factory=dict)
    enterprise_id: Optional[str] = None


class AuditRepository:
    """Executes parameterized SQLite operations with explicit transactions."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    @staticmethod
    def _parse_actions(raw_json: Optional[str]) -> Dict[str, str]:
        if not raw_json:
            return {}
        try:
            parsed = json.loads(raw_json)
            return {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}

    @classmethod
    def _row_to_record(cls, row: sqlite3.Row) -> AuditRecord:
        return AuditRecord(
            audit_id=str(row["audit_id"]),
            request_id=str(row["request_id"]),
            timestamp=str(row["timestamp"]),
            provider=str(row["provider"]),
            model=str(row["model"]),
            sanitized_prompt=str(row["sanitized_prompt"]),
            llm_status=str(row["llm_status"]),
            reinsertion_status=str(row["reinsertion_status"]),
            restored_entity_count=int(row["restored_entity_count"]),
            privacy_status=str(row["privacy_status"]),
            processing_latency_ms=float(row["processing_latency_ms"]),
            policy_version=str(row["policy_version"]),
            policy_purpose=str(row["policy_purpose"]),
            policy_decision=str(row["policy_decision"]),
            policy_actions=cls._parse_actions(row["policy_actions"]),
            enterprise_id=str(row["enterprise_id"]) if row["enterprise_id"] is not None else None,
        )

    def upsert(self, record: AuditRecord) -> None:
        """Insert or update an audit record by request_id using parameterized SQL."""
        sql = """
        INSERT INTO audit_logs (
            audit_id, request_id, timestamp, provider, model, sanitized_prompt,
            llm_status, reinsertion_status, restored_entity_count, privacy_status,
            processing_latency_ms, policy_version, policy_purpose, policy_decision,
            policy_actions
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(request_id) DO UPDATE SET
            timestamp = excluded.timestamp,
            provider = excluded.provider,
            model = excluded.model,
            sanitized_prompt = excluded.sanitized_prompt,
            llm_status = excluded.llm_status,
            reinsertion_status = excluded.reinsertion_status,
            restored_entity_count = excluded.restored_entity_count,
            privacy_status = excluded.privacy_status,
            processing_latency_ms = excluded.processing_latency_ms,
            policy_version = excluded.policy_version,
            policy_purpose = excluded.policy_purpose,
            policy_decision = excluded.policy_decision,
            policy_actions = excluded.policy_actions;
        """
        actions_json = json.dumps(record.policy_actions, separators=(",", ":"))
        params = (
            record.audit_id,
            record.request_id,
            record.timestamp,
            record.provider,
            record.model,
            record.sanitized_prompt,
            record.llm_status,
            record.reinsertion_status,
            record.restored_entity_count,
            record.privacy_status,
            record.processing_latency_ms,
            record.policy_version,
            record.policy_purpose,
            record.policy_decision,
            actions_json,
        )
        conn = get_connection(self.db_path)
        try:
            with conn:
                conn.execute(sql, params)
                if record.enterprise_id is not None:
                    conn.execute(
                        """
                        INSERT INTO audit_tenants (request_id, enterprise_id)
                        VALUES (?, ?)
                        ON CONFLICT(request_id) DO UPDATE SET
                            enterprise_id = excluded.enterprise_id;
                        """,
                        (record.request_id, record.enterprise_id),
                    )
        except sqlite3.Error as exc:
            logger.error("Audit DB upsert failed | request_id=%s | err=%s", record.request_id, type(exc).__name__)
            raise AuditDatabaseError("Failed to persist audit record.") from exc
        finally:
            conn.close()

    def update_reinsertion(
        self,
        request_id: str,
        reinsertion_status: str,
        restored_entity_count: int,
        processing_latency_ms: float,
    ) -> bool:
        """Update reinsertion outcome and total latency for an existing request_id."""
        sql = """
        UPDATE audit_logs
        SET reinsertion_status = ?,
            restored_entity_count = ?,
            processing_latency_ms = ?
        WHERE request_id = ?;
        """
        conn = get_connection(self.db_path)
        try:
            with conn:
                cursor = conn.execute(
                    sql,
                    (reinsertion_status, restored_entity_count, processing_latency_ms, request_id),
                )
                return cursor.rowcount > 0
        except sqlite3.Error as exc:
            logger.error("Audit DB update failed | request_id=%s | err=%s", request_id, type(exc).__name__)
            raise AuditDatabaseError("Failed to update audit reinsertion status.") from exc
        finally:
            conn.close()

    def update_policy_metadata(
        self,
        request_id: str,
        policy_version: str,
        policy_purpose: str,
        policy_decision: str,
        policy_actions: Dict[str, str],
    ) -> bool:
        """Update policy metadata for an existing request_id."""
        sql = """
        UPDATE audit_logs
        SET policy_version = ?,
            policy_purpose = ?,
            policy_decision = ?,
            policy_actions = ?
        WHERE request_id = ?;
        """
        actions_json = json.dumps(policy_actions, separators=(",", ":"))
        conn = get_connection(self.db_path)
        try:
            with conn:
                cursor = conn.execute(
                    sql,
                    (policy_version, policy_purpose, policy_decision, actions_json, request_id),
                )
                return cursor.rowcount > 0
        except sqlite3.Error as exc:
            logger.error("Audit DB policy update failed | request_id=%s | err=%s", request_id, type(exc).__name__)
            raise AuditDatabaseError("Failed to update audit policy metadata.") from exc
        finally:
            conn.close()

    def get_by_request_id(self, request_id: str) -> Optional[AuditRecord]:
        """Fetch a single audit record by exact request_id."""
        sql = """
        SELECT a.*, t.enterprise_id AS enterprise_id
        FROM audit_logs a
        LEFT JOIN audit_tenants t ON a.request_id = t.request_id
        WHERE a.request_id = ?;
        """
        conn = get_connection(self.db_path)
        try:
            row = conn.execute(sql, (request_id,)).fetchone()
            return self._row_to_record(row) if row is not None else None
        except sqlite3.Error as exc:
            logger.error("Audit DB query failed | request_id=%s | err=%s", request_id, type(exc).__name__)
            raise AuditDatabaseError("Failed to retrieve audit record.") from exc
        finally:
            conn.close()

    def list_recent(
        self,
        limit: int = 50,
        offset: int = 0,
        enterprise_id: Optional[str] = None,
    ) -> List[AuditRecord]:
        """List audit records ordered newest-first with optional tenant filtering."""
        conn = get_connection(self.db_path)
        try:
            if enterprise_id is not None:
                sql = """
                SELECT a.*, t.enterprise_id AS enterprise_id
                FROM audit_logs a
                INNER JOIN audit_tenants t ON a.request_id = t.request_id
                WHERE t.enterprise_id = ?
                ORDER BY a.timestamp DESC LIMIT ? OFFSET ?;
                """
                rows = conn.execute(sql, (enterprise_id, limit, offset)).fetchall()
            else:
                sql = """
                SELECT a.*, t.enterprise_id AS enterprise_id
                FROM audit_logs a
                LEFT JOIN audit_tenants t ON a.request_id = t.request_id
                ORDER BY a.timestamp DESC LIMIT ? OFFSET ?;
                """
                rows = conn.execute(sql, (limit, offset)).fetchall()
            return [self._row_to_record(row) for row in rows]
        except sqlite3.Error as exc:
            logger.error("Audit DB list failed | err=%s", type(exc).__name__)
            raise AuditDatabaseError("Failed to list audit records.") from exc
        finally:
            conn.close()

    def count(self, enterprise_id: Optional[str] = None) -> int:
        """Return total number of stored audit records (optionally tenant-filtered)."""
        conn = get_connection(self.db_path)
        try:
            if enterprise_id is not None:
                row = conn.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM audit_logs a
                    INNER JOIN audit_tenants t ON a.request_id = t.request_id
                    WHERE t.enterprise_id = ?;
                    """,
                    (enterprise_id,),
                ).fetchone()
            else:
                row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_logs;").fetchone()
            return int(row["cnt"]) if row is not None else 0
        except sqlite3.Error as exc:
            logger.error("Audit DB count failed | err=%s", type(exc).__name__)
            raise AuditDatabaseError("Failed to count audit records.") from exc
        finally:
            conn.close()
