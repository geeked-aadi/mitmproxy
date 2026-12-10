"""Separate SQLite database initialization for enterprise/auth users (M9.2.1)."""

import os
from pathlib import Path
import sqlite3
from typing import Optional, Union

from config import BACKEND_DIR, settings

_CREATE_USERS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('ADMIN', 'ENTERPRISE')),
    account_status TEXT NOT NULL CHECK (account_status IN ('PENDING', 'APPROVED', 'REJECTED', 'DISABLED')),
    created_at TEXT NOT NULL
);
"""


_CREATE_ACCESS_REQUESTS_SQL = """
CREATE TABLE IF NOT EXISTS access_requests (
    request_id TEXT PRIMARY KEY,
    enterprise_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    requested_entities TEXT NOT NULL,
    requested_actions TEXT NOT NULL,
    justification TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    reviewed_by TEXT,
    review_notes TEXT,
    reviewed_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (enterprise_id) REFERENCES users (user_id),
    FOREIGN KEY (reviewed_by) REFERENCES users (user_id)
);
"""

_CREATE_ENTERPRISE_PERMISSIONS_SQL = """
CREATE TABLE IF NOT EXISTS enterprise_permissions (
    permission_id TEXT PRIMARY KEY,
    enterprise_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    permitted_action TEXT NOT NULL CHECK (permitted_action IN ('ALLOW', 'MASK', 'TOKENIZE', 'BLOCK')),
    granted_by TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    permission_status TEXT NOT NULL CHECK (permission_status IN ('ACTIVE', 'REVOKED')),
    source_request_id TEXT,
    FOREIGN KEY (enterprise_id) REFERENCES users (user_id),
    FOREIGN KEY (granted_by) REFERENCES users (user_id),
    FOREIGN KEY (source_request_id) REFERENCES access_requests (request_id)
);
"""

_CREATE_AUTH_AUDIT_EVENTS_SQL = """
CREATE TABLE IF NOT EXISTS auth_audit_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    actor_id TEXT,
    actor_role TEXT,
    target_enterprise_id TEXT,
    target_request_id TEXT,
    details TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

_CREATE_INDEXES_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_access_requests_enterprise ON access_requests (enterprise_id, created_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_access_requests_status ON access_requests (status, created_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_enterprise_permissions_lookup ON enterprise_permissions (enterprise_id, purpose, permission_status);",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_enterprise_permissions_active_unique ON enterprise_permissions (enterprise_id, purpose, entity_type) WHERE permission_status = 'ACTIVE';",
    "CREATE INDEX IF NOT EXISTS idx_auth_audit_events_enterprise ON auth_audit_events (target_enterprise_id, created_at DESC);",
)


def resolve_auth_db_path(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Resolve the authentication SQLite path relative to backend/ if not absolute."""
    raw = db_path if db_path is not None else os.getenv("AUTH_DB_PATH", settings.auth_db_path)
    path = Path(raw)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    return path


def get_auth_connection(db_path: Path) -> sqlite3.Connection:
    """Open a short-lived SQLite connection for the auth database."""
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_auth_db(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Idempotently initialize the separate auth SQLite database with WAL mode."""
    resolved = resolve_auth_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = get_auth_connection(resolved)
    try:
        with conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(_CREATE_USERS_TABLE_SQL)
            conn.execute(_CREATE_ACCESS_REQUESTS_SQL)
            conn.execute(_CREATE_ENTERPRISE_PERMISSIONS_SQL)
            conn.execute(_CREATE_AUTH_AUDIT_EVENTS_SQL)
            for idx_sql in _CREATE_INDEXES_SQL:
                conn.execute(idx_sql)
    finally:
        conn.close()
    return resolved
