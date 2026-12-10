"""High-level SQLite audit service compatible with OutboundAuditStore."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Union
import uuid

from audit.audit_repository import AuditRecord, AuditRepository
from audit.database import init_db
from llm.llm_service import OutboundPayloadRecord


class AuditService:
    """Persists sanitized outbound LLM, policy, and reinsertion metadata to SQLite."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        self.db_path = init_db(db_path)
        self._repo = AuditRepository(self.db_path)

    def save(self, record: OutboundPayloadRecord) -> None:
        """Persist an OutboundPayloadRecord while preserving existing LLMService contract."""
        ts_str = (
            record.timestamp.astimezone(timezone.utc).isoformat()
            if isinstance(record.timestamp, datetime)
            else str(record.timestamp)
        )
        existing = self._repo.get_by_request_id(record.request_id)
        db_record = AuditRecord(
            audit_id=existing.audit_id if existing is not None else str(uuid.uuid4()),
            request_id=record.request_id,
            timestamp=ts_str,
            provider=record.provider,
            model=record.model,
            sanitized_prompt=record.sanitized_prompt,
            llm_status=record.llm_status,
            reinsertion_status=existing.reinsertion_status if existing is not None else "pending",
            restored_entity_count=existing.restored_entity_count if existing is not None else 0,
            privacy_status=existing.privacy_status if existing is not None else "sanitized",
            processing_latency_ms=existing.processing_latency_ms if existing is not None else 0.0,
            policy_version=existing.policy_version if existing is not None else "2026.11.1",
            policy_purpose=existing.policy_purpose if existing is not None else "GENERAL",
            policy_decision=existing.policy_decision if existing is not None else "TOKENIZE",
            policy_actions=existing.policy_actions if existing is not None else {},
            enterprise_id=existing.enterprise_id if existing is not None else None,
        )
        self._repo.upsert(db_record)

    def save_blocked_request(
        self,
        request_id: str,
        provider: str,
        model: str,
        policy_version: str,
        policy_purpose: str,
        policy_decision: str,
        policy_actions: Dict[str, str],
        processing_latency_ms: float,
        enterprise_id: Optional[str] = None,
    ) -> None:
        """Persist a safe blocked-request audit record without original input or PII."""
        db_record = AuditRecord(
            audit_id=str(uuid.uuid4()),
            request_id=request_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            provider=provider,
            model=model,
            sanitized_prompt="[BLOCKED_BY_POLICY]",
            llm_status="blocked",
            reinsertion_status="not_applicable",
            restored_entity_count=0,
            privacy_status="blocked_by_policy",
            processing_latency_ms=round(float(processing_latency_ms), 2),
            policy_version=policy_version,
            policy_purpose=policy_purpose,
            policy_decision=policy_decision,
            policy_actions=dict(policy_actions),
            enterprise_id=enterprise_id,
        )
        self._repo.upsert(db_record)

    def update_enterprise_id(self, request_id: str, enterprise_id: str) -> bool:
        """Attach tenant enterprise_id to an existing audit record."""
        existing = self._repo.get_by_request_id(request_id)
        if existing is None:
            return False
        updated = AuditRecord(
            audit_id=existing.audit_id,
            request_id=existing.request_id,
            timestamp=existing.timestamp,
            provider=existing.provider,
            model=existing.model,
            sanitized_prompt=existing.sanitized_prompt,
            llm_status=existing.llm_status,
            reinsertion_status=existing.reinsertion_status,
            restored_entity_count=existing.restored_entity_count,
            privacy_status=existing.privacy_status,
            processing_latency_ms=existing.processing_latency_ms,
            policy_version=existing.policy_version,
            policy_purpose=existing.policy_purpose,
            policy_decision=existing.policy_decision,
            policy_actions=existing.policy_actions,
            enterprise_id=enterprise_id,
        )
        self._repo.upsert(updated)
        return True

    def update_policy_metadata(
        self,
        request_id: str,
        policy_version: str,
        policy_purpose: str,
        policy_decision: str,
        policy_actions: Dict[str, str],
    ) -> bool:
        """Attach policy evaluation metadata to an existing request record."""
        return self._repo.update_policy_metadata(
            request_id=request_id,
            policy_version=policy_version,
            policy_purpose=policy_purpose,
            policy_decision=policy_decision,
            policy_actions=policy_actions,
        )

    def get(self, request_id: str) -> Optional[OutboundPayloadRecord]:
        """Retrieve an OutboundPayloadRecord by request_id (OutboundAuditStore compatible)."""
        row = self._repo.get_by_request_id(request_id)
        if row is None:
            return None
        return OutboundPayloadRecord(
            request_id=row.request_id,
            model=row.model,
            sanitized_prompt=row.sanitized_prompt,
            timestamp=datetime.fromisoformat(row.timestamp),
            tokenization_status="completed",
            llm_status=row.llm_status,
            provider=row.provider,
        )

    def get_audit_record(self, request_id: str) -> Optional[AuditRecord]:
        """Retrieve the full SQLite AuditRecord by request_id."""
        return self._repo.get_by_request_id(request_id)

    def update_reinsertion(
        self,
        request_id: str,
        reinsertion_status: str,
        restored_entity_count: int,
        processing_latency_ms: float,
    ) -> bool:
        """Update reinsertion status, restored count, and total latency."""
        return self._repo.update_reinsertion(
            request_id=request_id,
            reinsertion_status=reinsertion_status,
            restored_entity_count=restored_entity_count,
            processing_latency_ms=round(float(processing_latency_ms), 2),
        )

    def list_logs(
        self,
        limit: int = 50,
        offset: int = 0,
        enterprise_id: Optional[str] = None,
    ) -> List[AuditRecord]:
        """Return paginated sanitized audit records ordered newest-first."""
        return self._repo.list_recent(limit=limit, offset=offset, enterprise_id=enterprise_id)

    def count(self, enterprise_id: Optional[str] = None) -> int:
        """Return total number of persisted audit records."""
        return self._repo.count(enterprise_id=enterprise_id)
