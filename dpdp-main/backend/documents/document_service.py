"""Document processing and entity detection service (M10).

Orchestrates secure file validation, format extraction, local detection (Presidio, GLiNER,
Business Fields), M8 PolicyEngine evaluation, and tenant-isolated SQLite persistence.
"""

from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Tuple, Union
import uuid

from cryptography.fernet import Fernet, InvalidToken
from config import BACKEND_DIR, settings
from detection.entity_merger import EntityMerger
from detection.gliner_engine import GLiNERDetectionEngine
from detection.presidio_engine import PresidioDetectionEngine
from documents.business_recognizers import BusinessFieldRecognizer
from documents.file_validator import (
    FileValidationError,
    sanitize_filename,
    validate_file_metadata,
    validate_magic_bytes_and_structure,
)
from documents.parsers.base_parser import BaseDocumentParser, ExtractedDocument
from documents.parsers.csv_parser import CSVParser
from documents.parsers.docx_parser import DOCXParser
from documents.parsers.json_parser import JSONParser
from documents.parsers.pdf_parser import PDFParser
from documents.parsers.txt_parser import TXTParser
from documents.parsers.xlsx_parser import XLSXParser
from policy.policy_engine import PolicyEngine
from schemas.detection_schema import DetectedEntity
from schemas.document_schema import (
    DetectedDocumentEntity,
    DocumentExtractionResponse,
    DocumentStatusResponse,
    DocumentSummary,
    TableStructure,
)
from security.key_manager import KeyManager

logger = logging.getLogger("privacy_gateway.documents.service")

_CREATE_DOCUMENTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS documents (
    document_id TEXT PRIMARY KEY,
    enterprise_id TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    file_format TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PROCESSED', 'FAILED', 'POLICY_VIOLATION')),
    total_pages INTEGER DEFAULT 1,
    total_characters INTEGER DEFAULT 0,
    total_entities_detected INTEGER DEFAULT 0,
    policy_decision TEXT NOT NULL,
    blocked_entity_types TEXT NOT NULL,
    extraction_json TEXT NOT NULL,
    entities_json TEXT NOT NULL,
    error_message TEXT,
    created_at TEXT NOT NULL,
    encrypted_full_text TEXT DEFAULT NULL
);
CREATE INDEX IF NOT EXISTS idx_documents_enterprise ON documents (enterprise_id, created_at DESC);
"""

_CREATE_DOCUMENT_ANALYSES_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS document_analyses (
    analysis_id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL,
    enterprise_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN (
        'PROCESSING', 'COMPLETED', 'FAILED', 
        'FAILED_SECURITY_VALIDATION', 'FAILED_SCHEMA_VALIDATION', 
        'POLICY_BLOCKED'
    )),
    analysis_json TEXT NOT NULL,
    trust_score REAL NOT NULL,
    trust_breakdown_json TEXT NOT NULL,
    sanitized_prompt TEXT NOT NULL,
    review_status TEXT DEFAULT 'PENDING' CHECK (review_status IN ('PENDING', 'APPROVED', 'REJECTED')),
    reviewer_notes TEXT,
    reviewed_at TEXT,
    created_at TEXT NOT NULL,
    policy_version_tag TEXT DEFAULT NULL,
    page_analyses_json TEXT DEFAULT NULL,
    FOREIGN KEY (document_id) REFERENCES documents (document_id)
);
CREATE INDEX IF NOT EXISTS idx_doc_analyses_enterprise 
ON document_analyses (enterprise_id, document_id, created_at DESC);
"""


def _mask_value(entity_type: str, raw_value: str) -> str:
    """Generate safe masked preview for detected entities without leaking raw values."""
    val = raw_value.strip()
    length = len(val)

    if entity_type == "PAN" and length >= 10:
        return f"{val[:2]}****{val[-2:]}"
    elif entity_type == "AADHAAR" and length >= 12:
        return f"****-****-{val[-4:]}"
    elif entity_type == "EMAIL" and "@" in val:
        parts = val.split("@")
        return f"{parts[0][:1]}***@{parts[1]}"
    elif entity_type == "PHONE" and length >= 10:
        return f"{val[:2]}******{val[-2:]}"
    elif entity_type in {"LOAN_AMOUNT", "ANNUAL_INCOME"}:
        return f"[{entity_type}: {val}]"
    elif length > 4:
        return f"{val[:1]}{'*' * (length - 2)}{val[-1:]}"
    else:
        return f"[{entity_type}_REDACTED]"


def _create_sanitized_preview(
    text: str,
    entities: List[DetectedEntity],
    max_preview_len: int = 500_000,
) -> str:
    """Create a preview of text where all detected entity spans are replaced with masked tokens."""
    if not text:
        return ""

    # Sort entities in reverse order by start offset to avoid shifting offsets
    sorted_entities = sorted(entities, key=lambda e: e.start, reverse=True)
    chars = list(text)

    for ent in sorted_entities:
        if 0 <= ent.start < ent.end <= len(chars):
            replacement = list(f"[{ent.entity_type}: {_mask_value(ent.entity_type, ent.text)}]")
            chars[ent.start : ent.end] = replacement

    sanitized = "".join(chars)
    if len(sanitized) > max_preview_len:
        sanitized = sanitized[:max_preview_len] + "\n... [Preview truncated for security]"
    return sanitized


class DocumentService:
    """Service handling multi-format document parsing, privacy policy evaluation, and persistence."""

    def __init__(
        self,
        presidio_engine: PresidioDetectionEngine,
        gliner_engine: Optional[GLiNERDetectionEngine],
        entity_merger: EntityMerger,
        policy_engine: PolicyEngine,
        db_path: Optional[Union[str, Path]] = None,
    ):
        self.presidio_engine = presidio_engine
        self.gliner_engine = gliner_engine
        self.entity_merger = entity_merger
        self.policy_engine = policy_engine
        self.business_recognizer = BusinessFieldRecognizer()

        # Parsers registry
        self.parsers: Dict[str, BaseDocumentParser] = {
            "pdf": PDFParser(),
            "docx": DOCXParser(),
            "xlsx": XLSXParser(),
            "csv": CSVParser(),
            "json": JSONParser(),
            "txt": TXTParser(),
        }

        # Initialize SQLite database
        raw_db_path = db_path if db_path is not None else settings.documents_db_path
        self.db_path = Path(raw_db_path)
        if not self.db_path.is_absolute():
            self.db_path = BACKEND_DIR / self.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._get_connection() as conn:
            conn.executescript(_CREATE_DOCUMENTS_TABLE_SQL)
            # Idempotently add encrypted_full_text to documents table if missing
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(documents);").fetchall()}
            if "encrypted_full_text" not in cols:
                conn.execute("ALTER TABLE documents ADD COLUMN encrypted_full_text TEXT DEFAULT NULL;")
                logger.info("Database migration: added encrypted_full_text column to documents table")
            conn.executescript(_CREATE_DOCUMENT_ANALYSES_TABLE_SQL)

    @staticmethod
    def _encrypt_text(text: str) -> str:
        """Encrypt plaintext document text using Fernet key from KeyManager."""
        key = KeyManager.load_fernet_key()
        f = Fernet(key)
        return f.encrypt(text.encode("utf-8")).decode("utf-8")

    @staticmethod
    def _decrypt_text(ciphertext_str: str) -> str:
        """Decrypt Fernet-encrypted ciphertext string back to plaintext."""
        if not ciphertext_str or not ciphertext_str.strip():
            raise ValueError("Encrypted ciphertext must not be empty.")
        key = KeyManager.load_fernet_key()
        f = Fernet(key)
        try:
            return f.decrypt(ciphertext_str.strip().encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt document text: invalid token or corrupted ciphertext.") from exc

    def process_document(
        self,
        file_bytes: bytes,
        original_filename: str,
        content_type: str,
        enterprise_id: str,
        purpose: str,
        enterprise_permissions: Dict[str, str],
    ) -> Dict[str, Any]:
        """Validate, extract, detect PII and business fields, evaluate policy, and persist."""
        document_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        file_size = len(file_bytes)
        safe_filename = sanitize_filename(original_filename)

        logger.info(
            "Document processing started | doc_id=%s | tenant=%s | size_bytes=%d | purpose=%s",
            document_id,
            enterprise_id,
            file_size,
            purpose,
        )

        try:
            # 1. Validate metadata
            ext = validate_file_metadata(safe_filename, content_type, file_size)

            # 2. Validate magic bytes and archive safety
            validate_magic_bytes_and_structure(file_bytes, ext)

            # 3. Select parser
            parser = self.parsers.get(ext)
            if not parser:
                raise FileValidationError(f"No parser available for extension '{ext}'.")

            # 4. Extract text and tabular structures
            extracted: ExtractedDocument = parser.parse(file_bytes, safe_filename)

            # 5. Local Detection
            presidio_entities = (
                self.presidio_engine.detect(extracted.extracted_text)
                if extracted.extracted_text.strip()
                else []
            )

            gliner_entities = []
            if (
                self.gliner_engine
                and self.gliner_engine.initialized
                and extracted.extracted_text.strip()
            ):
                gliner_entities = self.gliner_engine.predict(extracted.extracted_text)

            business_entities = (
                self.business_recognizer.detect(extracted.extracted_text, extracted.tables)
                if extracted.extracted_text.strip()
                else []
            )

            # Merge detections (GLiNER + Business fields + Presidio)
            merged_entities = self.entity_merger.merge(
                extracted.extracted_text,
                presidio_entities,
                gliner_entities + business_entities,
            )

            # 6. Policy Engine Evaluation
            policy_eval = self.policy_engine.evaluate_for_enterprise(
                entities=merged_entities,
                enterprise_permissions=enterprise_permissions,
                purpose=purpose,
            )

            status = "POLICY_VIOLATION" if policy_eval.blocked else "PROCESSED"

            # 7. Safe entity representations (NO RAW PII EXPOSED)
            detected_items: List[Dict[str, Any]] = []
            for idx, ent in enumerate(merged_entities):
                action = (
                    policy_eval.entity_action_by_index[idx]
                    if idx < len(policy_eval.entity_action_by_index)
                    else "BLOCK"
                )
                detected_items.append({
                    "entity_type": ent.entity_type,
                    "start": ent.start,
                    "end": ent.end,
                    "confidence": ent.confidence,
                    "source": ent.source,
                    "policy_action": action,
                    "masked_preview": _mask_value(ent.entity_type, ent.text),
                })

            # Create sanitized preview
            sanitized_preview = _create_sanitized_preview(extracted.extracted_text, merged_entities)

            # Sanitize table data: mask any cells that contain detected PII
            clean_tables = self._sanitize_tables(extracted.tables, merged_entities)

            extraction_payload = {
                "file_format": ext.upper(),
                "page_count": extracted.page_count,
                "table_count": len(clean_tables),
                "sanitized_preview": sanitized_preview,
                "tables": clean_tables,
            }

            # Encrypt full extracted text before persistence (zero plaintext storage)
            encrypted_text: Optional[str] = None
            if extracted.extracted_text and extracted.extracted_text.strip():
                encrypted_text = self._encrypt_text(extracted.extracted_text)

            # 8. Persist to database
            with self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO documents (
                        document_id, enterprise_id, original_filename, file_format,
                        file_size_bytes, purpose, status, total_pages, total_characters,
                        total_entities_detected, policy_decision, blocked_entity_types,
                        extraction_json, entities_json, error_message, created_at,
                        encrypted_full_text
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        document_id,
                        enterprise_id,
                        safe_filename,
                        ext.upper(),
                        file_size,
                        purpose,
                        status,
                        extracted.page_count,
                        extracted.character_count,
                        len(merged_entities),
                        policy_eval.policy_decision,
                        json.dumps(list(policy_eval.blocked_entity_types)),
                        json.dumps(extraction_payload),
                        json.dumps(detected_items),
                        None,
                        created_at,
                        encrypted_text,
                    ),
                )

            logger.info(
                "Document processed successfully | doc_id=%s | status=%s | entities=%d | decision=%s",
                document_id,
                status,
                len(merged_entities),
                policy_eval.policy_decision,
            )

            return {
                "document_id": document_id,
                "original_filename": safe_filename,
                "file_format": ext.upper(),
                "file_size_bytes": file_size,
                "status": status,
                "purpose": purpose,
                "total_pages": extracted.page_count,
                "total_characters": extracted.character_count,
                "total_entities_detected": len(merged_entities),
                "policy_decision": policy_eval.policy_decision,
                "blocked_entity_types": list(policy_eval.blocked_entity_types),
                "created_at": created_at,
            }

        except Exception as exc:
            error_msg = str(exc)
            logger.warning("Document processing failed | doc_id=%s | error=%s", document_id, type(exc).__name__)
            # Persist failure record
            with self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO documents (
                        document_id, enterprise_id, original_filename, file_format,
                        file_size_bytes, purpose, status, total_pages, total_characters,
                        total_entities_detected, policy_decision, blocked_entity_types,
                        extraction_json, entities_json, error_message, created_at,
                        encrypted_full_text
                    ) VALUES (?, ?, ?, ?, ?, ?, 'FAILED', 0, 0, 0, 'BLOCK', '[]', '{}', '[]', ?, ?, NULL);
                    """,
                    (
                        document_id,
                        enterprise_id,
                        safe_filename,
                        ext.upper() if "ext" in locals() else "UNKNOWN",
                        file_size,
                        purpose,
                        error_msg,
                        created_at,
                    ),
                )
            raise

    def list_documents(self, enterprise_id: str) -> List[DocumentSummary]:
        """Return documents belonging strictly to the calling enterprise."""
        with self._get_connection() as conn:
            rows = conn.execute(
                """
                SELECT document_id, enterprise_id, original_filename, file_format,
                       file_size_bytes, purpose, status, total_pages, total_characters,
                       total_entities_detected, policy_decision, created_at
                FROM documents
                WHERE enterprise_id = ?
                ORDER BY created_at DESC;
                """,
                (enterprise_id,),
            ).fetchall()

            return [
                DocumentSummary(
                    document_id=row["document_id"],
                    enterprise_id=row["enterprise_id"],
                    original_filename=row["original_filename"],
                    file_format=row["file_format"],
                    file_size_bytes=row["file_size_bytes"],
                    purpose=row["purpose"],
                    status=row["status"],
                    total_pages=row["total_pages"],
                    total_characters=row["total_characters"],
                    total_entities_detected=row["total_entities_detected"],
                    policy_decision=row["policy_decision"],
                    created_at=row["created_at"],
                )
                for row in rows
            ]

    def get_document_status(self, document_id: str, enterprise_id: str) -> Optional[DocumentStatusResponse]:
        """Get high-level status of a document enforcing tenant isolation."""
        with self._get_connection() as conn:
            row = conn.execute(
                """
                SELECT document_id, status, error_message, created_at
                FROM documents
                WHERE document_id = ? AND enterprise_id = ?;
                """,
                (document_id, enterprise_id),
            ).fetchone()

            if not row:
                return None

            progress = 100 if row["status"] in {"PROCESSED", "POLICY_VIOLATION", "FAILED"} else 50
            return DocumentStatusResponse(
                success=True,
                document_id=row["document_id"],
                status=row["status"],
                progress_percent=progress,
                error_message=row["error_message"],
                created_at=row["created_at"],
            )

    def get_document_extraction(
        self, document_id: str, enterprise_id: str
    ) -> Optional[DocumentExtractionResponse]:
        """Return extraction metadata and sanitized preview enforcing tenant isolation."""
        with self._get_connection() as conn:
            row = conn.execute(
                """
                SELECT document_id, file_format, extraction_json
                FROM documents
                WHERE document_id = ? AND enterprise_id = ?;
                """,
                (document_id, enterprise_id),
            ).fetchone()

            if not row:
                return None

            payload = json.loads(row["extraction_json"]) if row["extraction_json"] else {}
            tables = [
                TableStructure(
                    table_index=t.get("table_index", 0),
                    sheet_or_page=t.get("sheet_or_page", ""),
                    headers=t.get("headers", []),
                    rows=t.get("rows", []),
                )
                for t in payload.get("tables", [])
            ]

            return DocumentExtractionResponse(
                success=True,
                document_id=row["document_id"],
                file_format=row["file_format"],
                page_count=payload.get("page_count", 1),
                table_count=payload.get("table_count", len(tables)),
                sanitized_preview=payload.get("sanitized_preview", ""),
                tables=tables,
            )

    def get_document_entities(
        self, document_id: str, enterprise_id: str
    ) -> Optional[Dict[str, Any]]:
        """Return detected entities and policy outcomes with masked preview."""
        with self._get_connection() as conn:
            row = conn.execute(
                """
                SELECT document_id, purpose, policy_decision, total_entities_detected,
                       blocked_entity_types, entities_json
                FROM documents
                WHERE document_id = ? AND enterprise_id = ?;
                """,
                (document_id, enterprise_id),
            ).fetchone()

            if not row:
                return None

            entities_raw = json.loads(row["entities_json"]) if row["entities_json"] else []
            blocked_types = json.loads(row["blocked_entity_types"]) if row["blocked_entity_types"] else []

            return {
                "success": True,
                "document_id": row["document_id"],
                "purpose": row["purpose"],
                "policy_decision": row["policy_decision"],
                "total_entities": row["total_entities_detected"],
                "entities": entities_raw,
                "blocked_entity_types": blocked_types,
            }

    @staticmethod
    def _sanitize_tables(
        tables: List[Dict[str, Any]],
        entities: List[DetectedEntity],
    ) -> List[Dict[str, Any]]:
        """Mask cells that match detected PII values to ensure no raw PII in table preview."""
        clean_tables: List[Dict[str, Any]] = []
        pii_entity_map = {ent.text.strip(): ent.entity_type for ent in entities}

        for tbl in tables:
            clean_headers = list(tbl.get("headers", []))
            clean_rows = []
            for row in tbl.get("rows", []):
                new_row = []
                for cell in row:
                    cell_str = str(cell).strip()
                    if cell_str in pii_entity_map:
                        etype = pii_entity_map[cell_str]
                        new_row.append(f"[{etype}: {_mask_value(etype, cell_str)}]")
                    else:
                        new_row.append(cell_str)
                clean_rows.append(new_row)

            clean_tables.append({
                "table_index": tbl.get("table_index", 0),
                "sheet_or_page": tbl.get("sheet_or_page", ""),
                "headers": clean_headers,
                "rows": clean_rows,
            })

        return clean_tables

    def get_decrypted_document_text(
        self, document_id: str, enterprise_id: str
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Retrieve and decrypt full document text enforcing tenant isolation.

        Returns:
            (decrypted_text, metadata_dict) if document exists and contains encrypted full text.
            (None, metadata_dict) if document exists but is legacy (encrypted_full_text is NULL).
            (None, None) if document does not exist or belongs to another tenant.
        """
        with self._get_connection() as conn:
            row = conn.execute(
                """
                SELECT document_id, enterprise_id, original_filename, file_format,
                       file_size_bytes, purpose, status, total_pages, total_characters,
                       total_entities_detected, policy_decision, blocked_entity_types,
                       extraction_json, entities_json, error_message, created_at,
                       encrypted_full_text
                FROM documents
                WHERE document_id = ? AND enterprise_id = ?;
                """,
                (document_id, enterprise_id),
            ).fetchone()

            if not row:
                return None, None

            meta = dict(row)
            encrypted_text = row["encrypted_full_text"]
            if not encrypted_text:
                return None, meta

            decrypted = self._decrypt_text(encrypted_text)
            return decrypted, meta
