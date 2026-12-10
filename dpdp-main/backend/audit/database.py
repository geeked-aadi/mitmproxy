"""SQLite database initialization and short-lived connection management."""

from pathlib import Path
import sqlite3
from typing import Optional, Union

from config import BACKEND_DIR, settings

_CREATE_AUDIT_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id TEXT PRIMARY KEY,
    request_id TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    sanitized_prompt TEXT NOT NULL,
    llm_status TEXT NOT NULL,
    reinsertion_status TEXT NOT NULL,
    restored_entity_count INTEGER NOT NULL,
    privacy_status TEXT NOT NULL,
    processing_latency_ms REAL NOT NULL,
    policy_version TEXT NOT NULL DEFAULT '2026.11.1',
    policy_purpose TEXT NOT NULL DEFAULT 'GENERAL',
    policy_decision TEXT NOT NULL DEFAULT 'TOKENIZE',
    policy_actions TEXT NOT NULL DEFAULT '{}'
);
"""

_POLICY_COLUMNS = (
    ("policy_version", "TEXT NOT NULL DEFAULT '2026.11.1'"),
    ("policy_purpose", "TEXT NOT NULL DEFAULT 'GENERAL'"),
    ("policy_decision", "TEXT NOT NULL DEFAULT 'TOKENIZE'"),
    ("policy_actions", "TEXT NOT NULL DEFAULT '{}'"),
)

_CREATE_AUDIT_TENANTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_tenants (
    request_id TEXT PRIMARY KEY,
    enterprise_id TEXT NOT NULL
);
"""

_CREATE_TIMESTAMP_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp DESC);
"""

_CREATE_ENTERPRISE_INDEX_SQL = """
CREATE INDEX IF NOT EXISTS idx_audit_tenants_enterprise ON audit_tenants (enterprise_id, request_id);
"""


def resolve_db_path(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Resolve the SQLite database path relative to backend/ if not absolute."""
    raw = db_path if db_path is not None else settings.audit_db_path
    path = Path(raw)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    return path


def get_connection(db_path: Path) -> sqlite3.Connection:
    """Open a short-lived SQLite connection with row access by column name."""
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Ensure database directory exists, enable WAL mode, and create audit_logs table."""
    resolved = resolve_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection(resolved)
    try:
        with conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(_CREATE_AUDIT_TABLE_SQL)
            conn.execute(_CREATE_AUDIT_TENANTS_TABLE_SQL)
            conn.execute(_CREATE_TIMESTAMP_INDEX_SQL)
            existing_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(audit_logs);").fetchall()
            }
            for col_name, col_def in _POLICY_COLUMNS:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE audit_logs ADD COLUMN {col_name} {col_def};")
            conn.execute(_CREATE_ENTERPRISE_INDEX_SQL)
    finally:
        conn.close()
    return resolved
