"""Unit tests for SQLite AuditService, AuditRepository, and security invariants (Milestone 7)."""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from audit.audit_service import AuditService
from llm.llm_service import OutboundPayloadRecord


def test_sqlite_init_insert_update_retrieve_pagination_and_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_test.db"
    service = AuditService(db_path=db_file)
    assert db_file.exists()

    rec1 = OutboundPayloadRecord(
        request_id="req-101",
        model="gemini-3.6-flash",
        sanitized_prompt="My name is <PERSON_1>.",
        timestamp=datetime(2026, 11, 12, 10, 0, 0, tzinfo=timezone.utc),
        tokenization_status="completed",
        llm_status="completed",
        provider="gemini",
    )
    rec2 = OutboundPayloadRecord(
        request_id="req-102",
        model="qwen2.5:1.5b",
        sanitized_prompt="My PAN is <PAN_1>.",
        timestamp=datetime(2026, 11, 12, 10, 1, 0, tzinfo=timezone.utc),
        tokenization_status="completed",
        llm_status="completed",
        provider="ollama",
    )
    service.save(rec1)
    service.save(rec2)

    assert service.count() == 2
    assert service.update_reinsertion("req-101", "completed", 1, 145.678) is True

    # Simulate server restart by creating a new AuditService instance pointing to same DB
    restarted_service = AuditService(db_path=db_file)
    assert restarted_service.count() == 2

    fetched = restarted_service.get_audit_record("req-101")
    assert fetched is not None
    assert fetched.provider == "gemini"
    assert fetched.model == "gemini-3.6-flash"
    assert fetched.sanitized_prompt == "My name is <PERSON_1>."
    assert fetched.reinsertion_status == "completed"
    assert fetched.restored_entity_count == 1
    assert fetched.processing_latency_ms == 145.68

    # Pagination (newest first)
    page1 = restarted_service.list_logs(limit=1, offset=0)
    page2 = restarted_service.list_logs(limit=1, offset=1)
    assert [r.request_id for r in page1] == ["req-102"]
    assert [r.request_id for r in page2] == ["req-101"]


def test_sqlite_sql_injection_resistance_and_missing_id(tmp_path: Path) -> None:
    db_file = tmp_path / "sqli_test.db"
    service = AuditService(db_path=db_file)

    assert service.get_audit_record("non-existent-id") is None
    malicious_id = "req-1' OR '1'='1'; DROP TABLE audit_logs; --"
    assert service.get_audit_record(malicious_id) is None

    # Table must still exist and work normally
    service.save(
        OutboundPayloadRecord(
            request_id=malicious_id,
            model="qwen2.5:1.5b",
            sanitized_prompt="Hello <PERSON_1>",
            timestamp=datetime.now(timezone.utc),
            tokenization_status="completed",
            llm_status="completed",
            provider="ollama",
        )
    )
    assert service.count() == 1
    assert service.get_audit_record(malicious_id) is not None


def test_sqlite_schema_never_stores_pii_or_restored_response(tmp_path: Path) -> None:
    db_file = tmp_path / "privacy_test.db"
    service = AuditService(db_path=db_file)
    service.save(
        OutboundPayloadRecord(
            request_id="req-priv",
            model="gemini-3.6-flash",
            sanitized_prompt="My name is <PERSON_1>.",
            timestamp=datetime.now(timezone.utc),
            tokenization_status="completed",
            llm_status="completed",
            provider="gemini",
        )
    )

    conn = sqlite3.connect(str(db_file))
    cols = {row[1] for row in conn.execute("PRAGMA table_info(audit_logs);").fetchall()}
    conn.close()

    assert "restored_response" not in cols
    assert "ciphertext" not in cols
    assert "original_text" not in cols
    assert cols == {
        "audit_id",
        "request_id",
        "timestamp",
        "provider",
        "model",
        "sanitized_prompt",
        "llm_status",
        "reinsertion_status",
        "restored_entity_count",
        "privacy_status",
        "processing_latency_ms",
        "policy_version",
        "policy_purpose",
        "policy_decision",
        "policy_actions",
    }
