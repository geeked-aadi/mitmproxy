"""Database-backed dynamic policy management service with configuration versioning and ReDoS protection."""

from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union
import uuid

from presidio_analyzer import Pattern, PatternRecognizer

from config import BACKEND_DIR, settings
from policy.policy_models import (
    CustomEntityCreateRequest,
    CustomEntityResponse,
    CustomEntityUpdateRequest,
    DynamicPurposeCreateRequest,
    DynamicPurposeUpdateRequest,
    PolicyAction,
    PolicyConfig,
    PolicyVersionHistoryResponse,
    PurposePolicy,
    PurposeSummaryResponse,
)

logger = logging.getLogger("privacy_gateway.policy_service")

# Standard PII entities supported natively by Presidio & GLiNER
STANDARD_ENTITIES: List[str] = [
    "PERSON",
    "PAN",
    "AADHAAR",
    "GSTIN",
    "VOTER_ID",
    "PASSPORT",
    "EMAIL",
    "PHONE",
    "ADDRESS",
    "LOCATION",
    "CREDIT_CARD",
    "IP_ADDRESS",
    "URL",
    "IBAN",
    "LOAN_AMOUNT",
    "ANNUAL_INCOME",
]

# Baseline native entity catalog metadata
BASELINE_SUPPORTED_ENTITIES: List[Dict[str, Any]] = [
    {
        "entity_type": "PERSON",
        "display_name": "Person Name",
        "category": "General PII",
        "description": "Full name of individual detected via spaCy NER and GLiNER zero-shot transformer.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.85,
    },
    {
        "entity_type": "PAN",
        "display_name": "Permanent Account Number (PAN)",
        "category": "National ID",
        "description": "Indian 10-character alphanumeric tax identifier with checksum verification.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.95,
    },
    {
        "entity_type": "AADHAAR",
        "display_name": "Aadhaar Number",
        "category": "National ID",
        "description": "12-digit Indian unique identity number with Verhoeff algorithm validation.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.95,
    },
    {
        "entity_type": "GSTIN",
        "display_name": "GST Identification Number",
        "category": "Tax ID",
        "description": "15-character Goods and Services Tax Identification Number for Indian businesses.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.95,
    },
    {
        "entity_type": "VOTER_ID",
        "display_name": "Voter ID (EPIC)",
        "category": "National ID",
        "description": "Election Commission of India Electoral Photo Identity Card.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.95,
    },
    {
        "entity_type": "PASSPORT",
        "display_name": "Passport Number",
        "category": "Travel ID",
        "description": "Indian travel passport number (1 letter + 7 digits) with structural validation.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.95,
    },
    {
        "entity_type": "ADDRESS",
        "display_name": "Residential / Commercial Address",
        "category": "Location",
        "description": "Street address, apartment, building, and postal locality detected via GLiNER.",
        "detection_method": "GLINER_LABEL",
        "gliner_label": "address",
        "confidence_score": 0.70,
    },
    {
        "entity_type": "LOCATION",
        "display_name": "Geographic Location",
        "category": "Location",
        "description": "City, district, state, or nation detected via GLiNER.",
        "detection_method": "GLINER_LABEL",
        "gliner_label": "location",
        "confidence_score": 0.75,
    },
    {
        "entity_type": "EMAIL",
        "display_name": "Email Address",
        "category": "Contact",
        "description": "Standard electronic mail address with RFC compliance pattern.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.90,
    },
    {
        "entity_type": "PHONE",
        "display_name": "Phone Number",
        "category": "Contact",
        "description": "Indian mobile (+91) and international telephone numbers.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.85,
    },
    {
        "entity_type": "CREDIT_CARD",
        "display_name": "Credit Card Number",
        "category": "Financial",
        "description": "Major credit/debit card numbers with Luhn checksum validation.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.95,
    },
    {
        "entity_type": "IP_ADDRESS",
        "display_name": "IP Address",
        "category": "Network",
        "description": "IPv4 and IPv6 network endpoint addresses.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.90,
    },
    {
        "entity_type": "URL",
        "display_name": "Web URL",
        "category": "Web",
        "description": "Uniform Resource Locators and web domain identifiers.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.85,
    },
    {
        "entity_type": "IBAN",
        "display_name": "International Bank Account Number",
        "category": "Financial",
        "description": "International Bank Account Number with MOD-97 checksum validation.",
        "detection_method": "EXISTING_PRESIDIO_RECOGNIZER",
        "confidence_score": 0.95,
    },
    {
        "entity_type": "LOAN_AMOUNT",
        "display_name": "Loan Amount (Business Field)",
        "category": "Financial",
        "description": "Contextual business field detecting loan or sanctioned amounts in documents.",
        "detection_method": "CONTEXTUAL",
        "confidence_score": 0.90,
    },
    {
        "entity_type": "ANNUAL_INCOME",
        "display_name": "Annual Income (Business Field)",
        "category": "Financial",
        "description": "Contextual business field detecting stated salary or yearly compensation in documents.",
        "detection_method": "CONTEXTUAL",
        "confidence_score": 0.90,
    },
]


def resolve_policy_db_path(db_path: Optional[Union[str, Path]] = None) -> Path:
    """Resolve policies SQLite database path relative to backend root."""
    raw = db_path if db_path is not None else settings.policy_db_path
    path = Path(raw)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def validate_safe_regex(pattern_str: str) -> re.Pattern:
    """Validate that a regular expression is syntactically sound and free of ReDoS risk."""
    if not pattern_str or not pattern_str.strip():
        raise ValueError("Regular expression pattern must not be empty.")

    cleaned = pattern_str.strip()
    if len(cleaned) > 250:
        raise ValueError("Pattern length exceeds maximum allowed limit of 250 characters.")

    # Reject known catastrophic backtracking syntax patterns
    # e.g., nested quantifiers (a+)+, (.*)*, ([0-9]+)+
    nested_quantifiers = [
        r"\([^)]*[\+\*]\)[\+\*]",
        r"\[[^\]]*[\+\*]\][\+\*]",
        r"\(\.\*(\.\*)+\)",
    ]
    for nq in nested_quantifiers:
        if re.search(nq, cleaned):
            raise ValueError(
                "Pattern rejected: Dangerous nested repetition structure detected (catastrophic backtracking / ReDoS risk)."
            )

    # Validate standard regex compilation
    try:
        compiled = re.compile(cleaned, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression syntax: {exc}") from exc

    # Probe execution against adversarial strings to confirm bounded execution time
    probes = [
        "a" * 35 + "!",
        "9" * 35 + "X",
        " " * 35 + "Z",
    ]
    for probe in probes:
        t0 = time.perf_counter()
        compiled.search(probe)
        elapsed = time.perf_counter() - t0
        if elapsed > 0.05:  # Over 50ms on a 36-char string indicates exponential complexity
            raise ValueError(
                "Pattern rejected: Execution exceeded safe latency limit on adversarial probe (ReDoS risk)."
            )

    return compiled


class PolicyService:
    """Manages dynamic privacy purposes, purpose-to-entity rules, custom recognizers, and version history."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        self.db_path = resolve_policy_db_path(db_path)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_db(self) -> None:
        """Create tables idempotently and seed baseline policies if empty."""
        with self._get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dynamic_purposes (
                    purpose_code TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    mapping_ttl_seconds INTEGER NOT NULL DEFAULT 900,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS purpose_entity_rules (
                    rule_id TEXT PRIMARY KEY,
                    purpose_code TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    default_action TEXT NOT NULL CHECK (default_action IN ('ALLOW', 'MASK', 'TOKENIZE', 'BLOCK')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (purpose_code) REFERENCES dynamic_purposes (purpose_code) ON DELETE CASCADE,
                    UNIQUE(purpose_code, entity_type)
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS custom_entity_definitions (
                    entity_type TEXT PRIMARY KEY,
                    category TEXT NOT NULL DEFAULT 'IDENTIFIER',
                    detection_method TEXT NOT NULL CHECK (detection_method IN ('REGEX', 'GLINER_LABEL', 'CONTEXTUAL', 'EXISTING_PRESIDIO_RECOGNIZER')),
                    pattern_regex TEXT,
                    context_keywords TEXT,
                    gliner_label TEXT,
                    confidence_score REAL NOT NULL DEFAULT 0.85,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_configuration_versions (
                    version_id TEXT PRIMARY KEY,
                    version_tag TEXT NOT NULL,
                    configuration_json TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    change_summary TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_rules_purpose ON purpose_entity_rules (purpose_code);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_versions_created ON policy_configuration_versions (created_at DESC);")

            # Idempotent migration for display_name and description in custom_entity_definitions
            cursor = conn.execute("PRAGMA table_info(custom_entity_definitions);")
            cols = {row["name"] for row in cursor.fetchall()}
            if "display_name" not in cols:
                conn.execute("ALTER TABLE custom_entity_definitions ADD COLUMN display_name TEXT;")
            if "description" not in cols:
                conn.execute("ALTER TABLE custom_entity_definitions ADD COLUMN description TEXT;")

            # Seed baseline native entities into custom_entity_definitions
            self._seed_baseline_entities(conn)

            # Check if seeding from default_policies.json is needed
            count = conn.execute("SELECT COUNT(*) as cnt FROM dynamic_purposes;").fetchone()["cnt"]
            if count == 0:
                self._seed_default_policies(conn)

    def _seed_baseline_entities(self, conn: sqlite3.Connection) -> None:
        """Seed all 16 existing MineArena supported entities into custom_entity_definitions."""
        now = datetime.now(timezone.utc).isoformat()
        for ent in BASELINE_SUPPORTED_ENTITIES:
            etype = ent["entity_type"]
            display = ent.get("display_name", etype.replace("_", " ").title())
            cat = ent.get("category", "IDENTIFIER")
            desc = ent.get("description", f"Supported native detection for {etype}")
            method = ent.get("detection_method", "EXISTING_PRESIDIO_RECOGNIZER")
            conf = ent.get("confidence_score", 0.85)
            gliner = ent.get("gliner_label")
            conn.execute(
                """
                INSERT OR IGNORE INTO custom_entity_definitions (
                    entity_type, display_name, category, description, detection_method,
                    pattern_regex, context_keywords, gliner_label, confidence_score,
                    is_active, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, NULL, '[]', ?, ?, 1, ?, ?);
                """,
                (etype, display, cat, desc, method, gliner, conf, now, now),
            )
            conn.execute(
                """
                UPDATE custom_entity_definitions
                SET display_name = COALESCE(display_name, ?),
                    description = COALESCE(description, ?)
                WHERE entity_type = ?;
                """,
                (display, desc, etype),
            )

    def _seed_default_policies(self, conn: sqlite3.Connection) -> None:
        """Seed baseline policies from default_policies.json into database."""
        seed_path = BACKEND_DIR / "policy" / "default_policies.json"
        now = datetime.now(timezone.utc).isoformat()
        if not seed_path.exists():
            logger.warning("Default policies file not found at %s; skipping seeding.", seed_path)
            return

        try:
            data = json.loads(seed_path.read_text(encoding="utf-8"))
            purposes = data.get("purposes", {})
            for p_code, p_data in purposes.items():
                p_code_clean = str(p_code).strip().upper()
                ttl = int(p_data.get("mapping_ttl_seconds", 900))
                conn.execute(
                    """
                    INSERT OR IGNORE INTO dynamic_purposes (
                        purpose_code, display_name, description, mapping_ttl_seconds, is_active, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 1, ?, ?);
                    """,
                    (p_code_clean, p_code_clean.replace("_", " ").title(), f"Baseline system policy for {p_code_clean}", ttl, now, now),
                )
                for ent_type, action in p_data.get("rules", {}).items():
                    action_clean = str(action).strip().upper()
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO purpose_entity_rules (
                            rule_id, purpose_code, entity_type, default_action, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (str(uuid.uuid4()), p_code_clean, ent_type.strip().upper(), action_clean, now, now),
                    )

            # Record initial baseline version
            version_id = str(uuid.uuid4())
            version_tag = data.get("policy_version", "2026.11.1")
            conn.execute(
                """
                INSERT OR IGNORE INTO policy_configuration_versions (
                    version_id, version_tag, configuration_json, created_by, change_summary, created_at
                ) VALUES (?, ?, ?, 'SYSTEM', 'Initial baseline migration from default_policies.json', ?);
                """,
                (version_id, version_tag, json.dumps(data), now),
            )
            logger.info("Database initialized and seeded with baseline policies | version=%s", version_tag)
        except Exception as exc:
            logger.error("Failed to seed baseline policies: %s", exc)

    # --------------------------------------------------------------------------
    # Active Policy Configuration
    # --------------------------------------------------------------------------
    def get_active_policy_config(self) -> PolicyConfig:
        """Construct PolicyConfig object from current database state."""
        with self._get_connection() as conn:
            # Get latest version tag
            v_row = conn.execute(
                "SELECT version_tag FROM policy_configuration_versions ORDER BY created_at DESC LIMIT 1;"
            ).fetchone()
            version_tag = v_row["version_tag"] if v_row else "2026.11.1"

            # Get active purposes
            p_rows = conn.execute(
                "SELECT purpose_code, mapping_ttl_seconds FROM dynamic_purposes WHERE is_active = 1;"
            ).fetchall()

            purposes_dict: Dict[str, PurposePolicy] = {}
            for p in p_rows:
                p_code = p["purpose_code"]
                rules_rows = conn.execute(
                    "SELECT entity_type, default_action FROM purpose_entity_rules WHERE purpose_code = ?;",
                    (p_code,),
                ).fetchall()
                rules = {r["entity_type"]: PolicyAction(r["default_action"]) for r in rules_rows}
                purposes_dict[p_code] = PurposePolicy(
                    mapping_ttl_seconds=p["mapping_ttl_seconds"],
                    rules=rules,
                )

            return PolicyConfig(
                policy_version="2026.11.1",
                default_action=PolicyAction.BLOCK,
                default_ttl_seconds=900,
                purposes=purposes_dict,
            )

    # --------------------------------------------------------------------------
    # Purpose Management
    # --------------------------------------------------------------------------
    def list_purposes(self, active_only: bool = False) -> List[PurposeSummaryResponse]:
        """List all registered processing purposes."""
        query = "SELECT * FROM dynamic_purposes"
        if active_only:
            query += " WHERE is_active = 1"
        query += " ORDER BY purpose_code ASC;"

        with self._get_connection() as conn:
            rows = conn.execute(query).fetchall()
            summaries: List[PurposeSummaryResponse] = []
            for r in rows:
                p_code = r["purpose_code"]
                rules = {
                    rule["entity_type"]: rule["default_action"]
                    for rule in conn.execute(
                        "SELECT entity_type, default_action FROM purpose_entity_rules WHERE purpose_code = ?;",
                        (p_code,),
                    ).fetchall()
                }
                summaries.append(
                    PurposeSummaryResponse(
                        purpose_code=p_code,
                        display_name=r["display_name"],
                        description=r["description"] or "",
                        mapping_ttl_seconds=r["mapping_ttl_seconds"],
                        is_active=bool(r["is_active"]),
                        rule_count=len(rules),
                        rules=rules,
                        updated_at=r["updated_at"],
                    )
                )
            return summaries

    def get_purpose(self, purpose_code: str) -> Optional[PurposeSummaryResponse]:
        """Get details for a single purpose."""
        clean_code = purpose_code.strip().upper()
        with self._get_connection() as conn:
            r = conn.execute("SELECT * FROM dynamic_purposes WHERE purpose_code = ?;", (clean_code,)).fetchone()
            if not r:
                return None
            rules = {
                rule["entity_type"]: rule["default_action"]
                for rule in conn.execute(
                    "SELECT entity_type, default_action FROM purpose_entity_rules WHERE purpose_code = ?;",
                    (clean_code,),
                ).fetchall()
            }
            return PurposeSummaryResponse(
                purpose_code=clean_code,
                display_name=r["display_name"],
                description=r["description"] or "",
                mapping_ttl_seconds=r["mapping_ttl_seconds"],
                is_active=bool(r["is_active"]),
                rule_count=len(rules),
                rules=rules,
                updated_at=r["updated_at"],
            )

    def create_purpose(self, admin_id: str, req: DynamicPurposeCreateRequest) -> PurposeSummaryResponse:
        """Register a new processing purpose and record version snapshot."""
        clean_code = req.purpose_code.strip().upper()
        now = datetime.now(timezone.utc).isoformat()

        with self._get_connection() as conn:
            existing = conn.execute("SELECT 1 FROM dynamic_purposes WHERE purpose_code = ?;", (clean_code,)).fetchone()
            if existing:
                raise ValueError(f"Purpose with code '{clean_code}' already exists.")

            conn.execute(
                """
                INSERT INTO dynamic_purposes (
                    purpose_code, display_name, description, mapping_ttl_seconds, is_active, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 1, ?, ?);
                """,
                (clean_code, req.display_name.strip(), req.description.strip(), req.mapping_ttl_seconds, now, now),
            )

            # Insert rules
            for ent_type, action in req.rules.items():
                conn.execute(
                    """
                    INSERT INTO purpose_entity_rules (
                        rule_id, purpose_code, entity_type, default_action, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (str(uuid.uuid4()), clean_code, ent_type.strip().upper(), action.value, now, now),
                )

        # Snapshot version
        self._record_version_snapshot(admin_id=admin_id, change_summary=f"Created purpose '{clean_code}': {req.change_summary}")
        return self.get_purpose(clean_code)  # type: ignore[return-value]

    def update_purpose(self, admin_id: str, purpose_code: str, req: DynamicPurposeUpdateRequest) -> PurposeSummaryResponse:
        """Update an existing processing purpose and record version snapshot."""
        clean_code = purpose_code.strip().upper()
        now = datetime.now(timezone.utc).isoformat()

        with self._get_connection() as conn:
            existing = conn.execute("SELECT * FROM dynamic_purposes WHERE purpose_code = ?;", (clean_code,)).fetchone()
            if not existing:
                raise KeyError(f"Purpose '{clean_code}' does not exist.")

            new_display = req.display_name.strip() if req.display_name is not None else existing["display_name"]
            new_desc = req.description.strip() if req.description is not None else existing["description"]
            new_ttl = req.mapping_ttl_seconds if req.mapping_ttl_seconds is not None else existing["mapping_ttl_seconds"]
            new_active = int(req.is_active) if req.is_active is not None else existing["is_active"]

            conn.execute(
                """
                UPDATE dynamic_purposes
                SET display_name = ?, description = ?, mapping_ttl_seconds = ?, is_active = ?, updated_at = ?
                WHERE purpose_code = ?;
                """,
                (new_display, new_desc, new_ttl, new_active, now, clean_code),
            )

            # If rules specified, replace them
            if req.rules is not None:
                conn.execute("DELETE FROM purpose_entity_rules WHERE purpose_code = ?;", (clean_code,))
                for ent_type, action in req.rules.items():
                    conn.execute(
                        """
                        INSERT INTO purpose_entity_rules (
                            rule_id, purpose_code, entity_type, default_action, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (str(uuid.uuid4()), clean_code, ent_type.strip().upper(), action.value, now, now),
                    )

        self._record_version_snapshot(admin_id=admin_id, change_summary=f"Updated purpose '{clean_code}': {req.change_summary}")
        return self.get_purpose(clean_code)  # type: ignore[return-value]

    def delete_purpose(self, admin_id: str, purpose_code: str) -> None:
        """Deactivate a processing purpose safely without removing historical snapshots."""
        clean_code = purpose_code.strip().upper()
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            existing = conn.execute(
                "SELECT * FROM dynamic_purposes WHERE purpose_code = ?;",
                (clean_code,),
            ).fetchone()
            if not existing:
                raise KeyError(f"Purpose '{clean_code}' does not exist.")

            conn.execute(
                "UPDATE dynamic_purposes SET is_active = 0, updated_at = ? WHERE purpose_code = ?;",
                (now, clean_code),
            )
        self._record_version_snapshot(
            admin_id=admin_id,
            change_summary=f"Deactivated processing purpose '{clean_code}'",
        )

    # --------------------------------------------------------------------------
    # Custom Entity Management & Detection Binding
    # --------------------------------------------------------------------------
    def list_custom_entities(self) -> List[CustomEntityResponse]:
        """List all defined custom entities."""
        with self._get_connection() as conn:
            rows = conn.execute("SELECT * FROM custom_entity_definitions ORDER BY entity_type ASC;").fetchall()
            return [
                CustomEntityResponse(
                    entity_type=r["entity_type"],
                    display_name=r["display_name"] or r["entity_type"].replace("_", " ").title(),
                    category=r["category"],
                    description=r["description"] or "",
                    detection_method=r["detection_method"],
                    pattern_regex=r["pattern_regex"],
                    context_keywords=json.loads(r["context_keywords"]) if r["context_keywords"] else [],
                    gliner_label=r["gliner_label"],
                    confidence_score=r["confidence_score"],
                    is_active=bool(r["is_active"]),
                    created_at=r["created_at"],
                    updated_at=r["updated_at"],
                )
                for r in rows
            ]

    def create_custom_entity(self, admin_id: str, req: CustomEntityCreateRequest) -> CustomEntityResponse:
        """Register a custom entity with validation against ReDoS vulnerabilities."""
        clean_type = req.entity_type.strip().upper()
        display = req.display_name.strip() if req.display_name else clean_type.replace("_", " ").title()
        desc = req.description.strip() if req.description else f"Custom recognizer for {clean_type}"
        now = datetime.now(timezone.utc).isoformat()

        # Method-specific validation
        if req.detection_method == "REGEX":
            if not req.pattern_regex:
                raise ValueError("pattern_regex is required for REGEX detection method.")
            validate_safe_regex(req.pattern_regex)
        elif req.detection_method == "GLINER_LABEL":
            if not req.gliner_label:
                req.gliner_label = clean_type.lower().replace("_", " ")
        elif req.detection_method == "CONTEXTUAL":
            if not req.context_keywords:
                raise ValueError("context_keywords must contain at least one keyword for CONTEXTUAL detection.")

        with self._get_connection() as conn:
            existing = conn.execute("SELECT 1 FROM custom_entity_definitions WHERE entity_type = ?;", (clean_type,)).fetchone()
            if existing:
                raise ValueError(f"Custom entity '{clean_type}' already exists.")

            conn.execute(
                """
                INSERT INTO custom_entity_definitions (
                    entity_type, display_name, category, description, detection_method, pattern_regex, context_keywords,
                    gliner_label, confidence_score, is_active, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?);
                """,
                (
                    clean_type,
                    display,
                    req.category.strip().upper(),
                    desc,
                    req.detection_method,
                    req.pattern_regex.strip() if req.pattern_regex else None,
                    json.dumps(req.context_keywords or []),
                    req.gliner_label.strip() if req.gliner_label else None,
                    req.confidence_score,
                    now,
                    now,
                ),
            )

        self._record_version_snapshot(admin_id=admin_id, change_summary=f"Registered custom entity '{clean_type}': {req.change_summary}")
        return self.get_custom_entity(clean_type)  # type: ignore[return-value]

    def get_custom_entity(self, entity_type: str) -> Optional[CustomEntityResponse]:
        """Get details for a custom entity."""
        clean_type = entity_type.strip().upper()
        with self._get_connection() as conn:
            r = conn.execute("SELECT * FROM custom_entity_definitions WHERE entity_type = ?;", (clean_type,)).fetchone()
            if not r:
                return None
            return CustomEntityResponse(
                entity_type=clean_type,
                display_name=r["display_name"] or clean_type.replace("_", " ").title(),
                category=r["category"],
                description=r["description"] or "",
                detection_method=r["detection_method"],
                pattern_regex=r["pattern_regex"],
                context_keywords=json.loads(r["context_keywords"]) if r["context_keywords"] else [],
                gliner_label=r["gliner_label"],
                confidence_score=r["confidence_score"],
                is_active=bool(r["is_active"]),
                created_at=r["created_at"],
                updated_at=r["updated_at"],
            )

    def update_custom_entity(self, admin_id: str, entity_type: str, req: CustomEntityUpdateRequest) -> CustomEntityResponse:
        """Update an existing custom entity."""
        clean_type = entity_type.strip().upper()
        now = datetime.now(timezone.utc).isoformat()

        with self._get_connection() as conn:
            existing = conn.execute("SELECT * FROM custom_entity_definitions WHERE entity_type = ?;", (clean_type,)).fetchone()
            if not existing:
                raise KeyError(f"Custom entity '{clean_type}' does not exist.")

            new_display = req.display_name.strip() if req.display_name is not None else existing["display_name"]
            new_cat = req.category.strip().upper() if req.category is not None else existing["category"]
            new_desc = req.description.strip() if req.description is not None else existing["description"]
            new_regex = req.pattern_regex if req.pattern_regex is not None else existing["pattern_regex"]
            if new_regex and existing["detection_method"] == "REGEX":
                validate_safe_regex(new_regex)

            new_kw = json.dumps(req.context_keywords) if req.context_keywords is not None else existing["context_keywords"]
            new_gliner = req.gliner_label if req.gliner_label is not None else existing["gliner_label"]
            new_conf = req.confidence_score if req.confidence_score is not None else existing["confidence_score"]
            new_act = int(req.is_active) if req.is_active is not None else existing["is_active"]

            conn.execute(
                """
                UPDATE custom_entity_definitions
                SET display_name = ?, category = ?, description = ?, pattern_regex = ?, context_keywords = ?, gliner_label = ?,
                    confidence_score = ?, is_active = ?, updated_at = ?
                WHERE entity_type = ?;
                """,
                (new_display, new_cat, new_desc, new_regex, new_kw, new_gliner, new_conf, new_act, now, clean_type),
            )

        self._record_version_snapshot(admin_id=admin_id, change_summary=f"Updated custom entity '{clean_type}': {req.change_summary}")
        return self.get_custom_entity(clean_type)  # type: ignore[return-value]
        return self.get_custom_entity(clean_type)  # type: ignore[return-value]

    # --------------------------------------------------------------------------
    # Dynamic Recognizer Registry Synchronization
    # --------------------------------------------------------------------------
    def sync_recognizers_to_engine(self, presidio_engine: Any, gliner_engine: Optional[Any] = None) -> int:
        """Bind active custom entities to runtime detection engines in memory."""
        registered_count = 0
        with self._get_connection() as conn:
            active_entities = conn.execute(
                "SELECT * FROM custom_entity_definitions WHERE is_active = 1;"
            ).fetchall()

        for ent in active_entities:
            etype = ent["entity_type"]
            method = ent["detection_method"]
            score = float(ent["confidence_score"])

            if method == "REGEX" and ent["pattern_regex"]:
                try:
                    pattern_obj = Pattern(name=f"{etype}_pattern", regex=ent["pattern_regex"], score=score)
                    recognizer = PatternRecognizer(
                        supported_entity=etype,
                        patterns=[pattern_obj],
                        name=f"CustomRecognizer_{etype}",
                    )
                    # Check if already present, replace if so
                    existing_recs = [r for r in presidio_engine.analyzer.registry.recognizers if r.supported_entities == [etype]]
                    for er in existing_recs:
                        presidio_engine.analyzer.registry.recognizers.remove(er)
                    presidio_engine.analyzer.registry.add_recognizer(recognizer)
                    registered_count += 1
                    logger.info("Bound custom REGEX recognizer to Presidio | entity=%s | score=%.2f", etype, score)
                except Exception as exc:
                    logger.error("Failed to register custom REGEX recognizer %s: %s", etype, exc)

            elif method == "GLINER_LABEL" and gliner_engine and gliner_engine.initialized:
                label = ent["gliner_label"] or etype.lower().replace("_", " ")
                if label not in gliner_engine.labels:
                    gliner_engine.labels.append(label)
                    registered_count += 1
                    logger.info("Added custom GLiNER label | entity=%s | label=%s", etype, label)

        return registered_count

    # --------------------------------------------------------------------------
    # Versioning & Audit History
    # --------------------------------------------------------------------------
    def _record_version_snapshot(self, admin_id: str, change_summary: str) -> str:
        """Create a new version snapshot of the complete active policy state."""
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            # Generate next version tag: format YYYY.MM.patch
            year_month = datetime.now(timezone.utc).strftime("%Y.%m")
            latest = conn.execute(
                "SELECT version_tag FROM policy_configuration_versions ORDER BY created_at DESC LIMIT 1;"
            ).fetchone()
            patch = 1
            if latest and latest["version_tag"].startswith(year_month):
                try:
                    parts = latest["version_tag"].split(".")
                    patch = int(parts[-1]) + 1
                except Exception:
                    patch = 1

            version_tag = f"{year_month}.{patch}"
            version_id = str(uuid.uuid4())

            # Export current full config
            purposes = self.list_purposes()
            entities = self.list_custom_entities()
            snapshot = {
                "version_tag": version_tag,
                "timestamp": now,
                "purposes": [p.model_dump() for p in purposes],
                "custom_entities": [e.model_dump() for e in entities],
            }

            conn.execute(
                """
                INSERT INTO policy_configuration_versions (
                    version_id, version_tag, configuration_json, created_by, change_summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                (version_id, version_tag, json.dumps(snapshot), admin_id, change_summary, now),
            )
            logger.info("Created policy configuration version snapshot | tag=%s | admin=%s", version_tag, admin_id)
            return version_id

    def list_version_history(self) -> List[PolicyVersionHistoryResponse]:
        """Retrieve chronological history of policy configuration changes."""
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT version_id, version_tag, created_by, change_summary, created_at FROM policy_configuration_versions ORDER BY created_at DESC;"
            ).fetchall()
            return [
                PolicyVersionHistoryResponse(
                    version_id=r["version_id"],
                    version_tag=r["version_tag"],
                    change_summary=r["change_summary"],
                    created_by=r["created_by"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    def rollback_to_version(self, admin_id: str, target_version_id: str) -> PolicyVersionHistoryResponse:
        """Restore an earlier policy snapshot as a new version without deleting history."""
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            target_row = conn.execute(
                "SELECT * FROM policy_configuration_versions WHERE version_id = ?;",
                (target_version_id,),
            ).fetchone()
            if not target_row:
                raise KeyError(f"Configuration version '{target_version_id}' not found.")

            snapshot = json.loads(target_row["configuration_json"])
            target_tag = target_row["version_tag"]

            # Clear current purposes & rules and restore from snapshot
            conn.execute("DELETE FROM purpose_entity_rules;")
            conn.execute("DELETE FROM dynamic_purposes;")

            for p in snapshot.get("purposes", []):
                p_code = p["purpose_code"]
                conn.execute(
                    """
                    INSERT INTO dynamic_purposes (
                        purpose_code, display_name, description, mapping_ttl_seconds, is_active, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (p_code, p["display_name"], p.get("description", ""), p.get("mapping_ttl_seconds", 900), int(p.get("is_active", True)), now, now),
                )
                for ent_type, action in p.get("rules", {}).items():
                    conn.execute(
                        """
                        INSERT INTO purpose_entity_rules (
                            rule_id, purpose_code, entity_type, default_action, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        (str(uuid.uuid4()), p_code, ent_type, action, now, now),
                    )

        # Record this rollback as a new version
        new_v_id = self._record_version_snapshot(
            admin_id=admin_id,
            change_summary=f"Rolled back to configuration version '{target_tag}' ({target_version_id[:8]})",
        )

        with self._get_connection() as conn:
            new_row = conn.execute(
                "SELECT version_id, version_tag, created_by, change_summary, created_at FROM policy_configuration_versions WHERE version_id = ?;",
                (new_v_id,),
            ).fetchone()
            return PolicyVersionHistoryResponse(
                version_id=new_row["version_id"],
                version_tag=new_row["version_tag"],
                change_summary=new_row["change_summary"],
                created_by=new_row["created_by"],
                created_at=new_row["created_at"],
            )
