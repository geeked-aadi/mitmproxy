"""Core DPDP detection and tokenization engine wrapping RICE-main/backend."""

from __future__ import annotations

import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
_DPDP_MAIN_BACKEND = REPO_ROOT / "dpdp-main" / "backend"
_RICE_MAIN_BACKEND = REPO_ROOT / "RICE-main" / "backend"
RICE_BACKEND = _DPDP_MAIN_BACKEND if _DPDP_MAIN_BACKEND.is_dir() else _RICE_MAIN_BACKEND
if str(RICE_BACKEND) not in sys.path:
    sys.path.insert(0, str(RICE_BACKEND))

from detection.entity_merger import EntityMerger  # noqa: E402
from detection.presidio_engine import PresidioDetectionEngine  # noqa: E402
from documents.business_recognizers import BusinessFieldRecognizer  # noqa: E402
from documents.parsers.base_parser import ExtractedDocument  # noqa: E402
from documents.parsers.csv_parser import CSVParser  # noqa: E402
from documents.parsers.docx_parser import DOCXParser  # noqa: E402
from documents.parsers.json_parser import JSONParser  # noqa: E402
from documents.parsers.pdf_parser import PDFParser  # noqa: E402
from documents.parsers.txt_parser import TXTParser  # noqa: E402
from documents.parsers.xlsx_parser import XLSXParser  # noqa: E402
from schemas.detection_schema import DetectedEntity  # noqa: E402
from tokenization.tokenizer import PIITokenizer, TokenizationResult  # noqa: E402
from utils.validators import validate_aadhaar_structure  # noqa: E402

from dpdp_gateway.schemas import DPDPDetectedEntitySummary, MaskMode  # noqa: E402

logger = logging.getLogger("dpdp_gateway.engine")

_LEADING_DETERMINERS = frozenset(
    {"my", "your", "our", "his", "her", "their", "its", "the", "a", "an", "this", "that", "these", "those", "some", "each", "every"}
)
_COMMON_NON_PII_NOUNS = frozenset(
    {
        "kitchen", "bedroom", "bathroom", "living room", "dining room", "room", "rooms",
        "home", "house", "apartment", "flat", "office", "desk", "table", "chair", "bed",
        "server", "servers", "database", "databases", "system", "systems", "network", "networks",
        "cloud", "browser", "app", "apps", "website", "page", "pages", "document", "documents",
        "file", "files", "folder", "folders", "section", "chapter", "appendix", "figure",
        "model", "models", "gateway", "proxy", "client", "user", "admin", "assistant",
        "python", "java", "javascript", "typescript", "linux", "windows", "docker", "json",
        "http", "https", "api", "url", "uri", "sql", "html", "css", "pdf", "csv",
    }
)
_CODE_SPAN_RE = re.compile(r"(?:__|_[a-zA-Z0-9]|[(){}\[\]=<>]|::|->)")
_HTTP_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.IGNORECASE)
_ADDRESS_HINT_RE = re.compile(
    r"(\d|\b(?:road|rd|street|st|lane|ln|avenue|ave|cross|main|layout|nagar|colony|"
    r"sector|phase|block|flat|apt|apartment|house|door|plot|floor|building|bldg|tower|"
    r"enclave|vihar|puram|ward|taluk|district|pin|pincode|marg|chowk|bazaar)\b)",
    re.IGNORECASE,
)
_DATE_OR_VER_RE = re.compile(r"^(?:v?\d+\.\d+\.\d+(?:\.\d+)?|\d{2,4}[-/]\d{1,2}[-/]\d{1,4})$", re.IGNORECASE)
_PASSPORT_CTX_RE = re.compile(r"\b(?:passport|travel\s+document|visa)\b", re.IGNORECASE)
_AADHAAR_CTX_RE = re.compile(r"\b(?:aadhaar|aadhar|uid|uidai|vid)\b", re.IGNORECASE)


def _filter_dpdp_false_positives(text: str, entities: List[DetectedEntity]) -> List[DetectedEntity]:
    """Eliminate noisy NER/regex false positives while keeping high-precision DPDP PII."""
    kept: List[DetectedEntity] = []
    min_gliner_conf = float(os.getenv("DPDP_GLINER_MIN_CONFIDENCE", "0.70"))

    for ent in entities:
        etype = ent.entity_type.upper()
        val = ent.text.strip()
        if not val:
            continue

        # 1. URLs: never corrupt code identifiers like `logging.getLogger` into `[MASKED_URL]tLogger`
        if etype == "URL":
            if not _HTTP_URL_RE.match(val):
                continue
            if ent.end < len(text) and (text[ent.end].isalnum() or text[ent.end] == "_"):
                continue

        # 2. GLiNER NER precision filters (PERSON / LOCATION / ADDRESS)
        if ent.source == "GLiNER":
            if ent.confidence < min_gliner_conf:
                continue
            if _CODE_SPAN_RE.search(val):
                continue
            words = val.split()
            # Strip leading possessive/determiner words like "My kitchen" -> "kitchen"
            core_words = [w.strip(".,;:!?\"'").lower() for w in words]
            while core_words and core_words[0] in _LEADING_DETERMINERS:
                core_words.pop(0)
            core_phrase = " ".join(core_words)
            if not core_phrase or core_phrase in _COMMON_NON_PII_NOUNS:
                continue
            if all(w in _COMMON_NON_PII_NOUNS for w in core_words):
                continue

            # If span started with a determiner (e.g. "My kitchen", "The office") and remainder isn't capitalized proper noun
            if words[0].lower() in _LEADING_DETERMINERS:
                remainder = " ".join(words[1:])
                if not remainder or not any(ch.isupper() for ch in remainder):
                    continue

            if etype == "PERSON":
                if len(core_words) == 1 and ent.confidence < 0.78:
                    continue
                if not any(ch.isupper() for ch in val):
                    continue
            elif etype == "LOCATION":
                if ent.confidence < 0.72:
                    continue
                if not any(ch.isupper() for ch in val):
                    continue
            elif etype == "ADDRESS":
                if not _ADDRESS_HINT_RE.search(val):
                    continue

        # 3. Regex / Presidio contextual guards for noisy PDF numbers/codes
        if etype == "PASSPORT":
            ctx_slice = text[max(0, ent.start - 80) : min(len(text), ent.end + 80)]
            if ent.confidence < 0.80 and not _PASSPORT_CTX_RE.search(ctx_slice):
                continue

        if etype == "AADHAAR":
            digits_only = re.sub(r"\D", "", val)
            is_compact = len(val) == len(digits_only)
            if is_compact:
                ctx_slice = text[max(0, ent.start - 80) : min(len(text), ent.end + 80)]
                res = validate_aadhaar_structure(val)
                if not res.checksum_valid and not _AADHAAR_CTX_RE.search(ctx_slice):
                    continue

        if etype == "PHONE":
            digits_only = re.sub(r"\D", "", val)
            if ent.confidence < 0.50 or len(digits_only) < 7 or _DATE_OR_VER_RE.match(val):
                continue

        if etype == "IP_ADDRESS":
            if ent.confidence < 0.60 or (ent.start > 0 and text[ent.start - 1].lower() == "v"):
                continue

        kept.append(ent)

    return kept

_TEXT_EXTENSIONS = frozenset(
    {
        "txt",
        "md",
        "markdown",
        "csv",
        "tsv",
        "json",
        "yaml",
        "yml",
        "xml",
        "html",
        "htm",
        "log",
        "ini",
        "cfg",
        "conf",
        "py",
        "js",
        "ts",
        "tsx",
        "jsx",
        "sql",
        "java",
        "go",
        "rs",
        "c",
        "cpp",
        "h",
        "sh",
        "ps1",
    }
)
_IMAGE_EXTENSIONS = frozenset({"png", "jpg", "jpeg", "webp", "bmp", "tiff"})


def build_dpdp_reason(
    entity_counts: Dict[str, int],
    *,
    scope: str = "prompt",
    action: str = "withheld",
) -> str:
    """Build a canonical, zero-PII DPDP policy reason string."""
    if not entity_counts:
        return ""
    total = sum(int(v) for v in entity_counts.values())
    parts = [f"{k} x{v}" for k, v in sorted(entity_counts.items())]
    summary = ", ".join(parts)
    if action == "masked":
        return f"Masked {total} sensitive personal data item(s) in {scope} under DPDP Act policy ({summary})."
    return f"Withheld under DPDP Act policy: detected {total} sensitive personal data item(s) in {scope} ({summary})."


def safe_masked_preview(entity_type: str, raw_value: str) -> str:
    """Return a redacted preview of a detected entity without exposing raw PII."""
    val = raw_value.strip()
    length = len(val)
    if entity_type == "PAN" and length >= 10:
        return f"{val[:2]}****{val[-2:]}"
    if entity_type == "AADHAAR" and length >= 12:
        return f"****-****-{val[-4:]}"
    if entity_type == "EMAIL" and "@" in val:
        local, domain = val.split("@", 1)
        return f"{local[:1]}***@{domain}"
    if entity_type == "PHONE" and length >= 10:
        return f"{val[:2]}******{val[-2:]}"
    if length > 4:
        return f"{val[:1]}{'*' * (length - 2)}{val[-1:]}"
    return f"[{entity_type}_REDACTED]"


class DPDPEngine:
    """Local Presidio + GLiNER + BusinessField PII detector and PIITokenizer wrapper."""

    def __init__(self, *, load_gliner: bool = True) -> None:
        self.presidio = PresidioDetectionEngine()
        self.gliner: Any | None = None
        if load_gliner:
            try:
                from detection.gliner_engine import GLiNERDetectionEngine

                local_only = os.getenv("GLINER_LOCAL_FILES_ONLY", "true").lower() == "true"
                self.gliner = GLiNERDetectionEngine(local_files_only=local_only)
            except Exception as exc:
                logger.warning("GLiNER unavailable, continuing with Presidio + BusinessField: %s", exc)
                self.gliner = None

        self.business = BusinessFieldRecognizer()
        self.merger = EntityMerger()
        self.tokenizer = PIITokenizer()
        self.parsers = {
            "pdf": PDFParser(),
            "docx": DOCXParser(),
            "xlsx": XLSXParser(),
            "csv": CSVParser(),
            "json": JSONParser(),
            "txt": TXTParser(),
        }

    @property
    def presidio_ready(self) -> bool:
        return bool(self.presidio and self.presidio.presidio_initialized)

    @property
    def gliner_ready(self) -> bool:
        return bool(self.gliner and getattr(self.gliner, "initialized", False))

    def detect(
        self,
        text: str,
        tables: Optional[List[Dict[str, Any]]] = None,
    ) -> List[DetectedEntity]:
        """Run Presidio + GLiNER + BusinessField detection and merge spans."""
        if not text or not text.strip():
            return []

        presidio_entities = self.presidio.detect(text)
        gliner_entities = self.gliner.predict(text) if self.gliner_ready else []
        business_entities = self.business.detect(text, tables)
        merged = self.merger.merge(text, presidio_entities, gliner_entities + business_entities)
        return _filter_dpdp_false_positives(text, merged)

    def mask(
        self,
        text: str,
        entities: Optional[List[DetectedEntity]] = None,
        *,
        mask_mode: MaskMode = "MASK",
    ) -> TokenizationResult:
        """Mask or tokenize detected PII in text using PIITokenizer."""
        if not text or not text.strip():
            return TokenizationResult(
                sanitized_text=text,
                total_entities=0,
                entity_counts={},
                placeholder_to_original={},
                leakage_validated=True,
            )

        detected = entities if entities is not None else self.detect(text)
        if not detected:
            return TokenizationResult(
                sanitized_text=text,
                total_entities=0,
                entity_counts={},
                placeholder_to_original={},
                leakage_validated=True,
            )

        action = "TOKENIZE" if mask_mode == "TOKENIZE" else "MASK"
        actions = [action] * len(detected)
        return self.tokenizer.tokenize(text, detected, entity_actions=actions)

    def scan_with_preview(
        self,
        text: str,
        *,
        mask_mode: MaskMode = "MASK",
        tables: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[List[DPDPDetectedEntitySummary], Dict[str, int], str]:
        """Detect PII and return safe entity summaries, counts, and masked text."""
        entities = self.detect(text, tables=tables)
        if not entities:
            return [], {}, text

        token_result = self.mask(text, entities, mask_mode=mask_mode)
        summaries = [
            DPDPDetectedEntitySummary(
                entity_type=ent.entity_type,
                masked_preview=safe_masked_preview(ent.entity_type, ent.text),
                start=ent.start,
                end=ent.end,
                confidence=round(float(ent.confidence), 4),
                source=ent.source,
                line=text.count("\n", 0, ent.start) + 1,
                location="prompt",
            )
            for ent in entities
        ]
        counts: Dict[str, int] = {}
        for ent in entities:
            counts[ent.entity_type] = counts.get(ent.entity_type, 0) + 1
        return summaries, counts, token_result.sanitized_text

    def extract_file(
        self,
        filename: str,
        mime: str,
        raw_bytes: bytes,
    ) -> ExtractedDocument:
        """Extract text and tables from supported documents or images."""
        ext = os.path.splitext(filename or "")[1].lower().lstrip(".")
        if not ext and mime:
            lower_mime = mime.lower()
            if "pdf" in lower_mime:
                ext = "pdf"
            elif "wordprocessingml" in lower_mime:
                ext = "docx"
            elif "spreadsheetml" in lower_mime:
                ext = "xlsx"
            elif "csv" in lower_mime:
                ext = "csv"
            elif "json" in lower_mime:
                ext = "json"
            elif "image/" in lower_mime:
                ext = lower_mime.split("/", 1)[1].split(";")[0].strip()
            elif "text/" in lower_mime:
                ext = "txt"

        if ext in self.parsers:
            try:
                doc = self.parsers[ext].parse(raw_bytes, filename)
                if ext == "pdf" and not doc.extracted_text.strip():
                    return self._extract_pdf_with_fitz(raw_bytes)
                return doc
            except Exception as exc:
                logger.warning("Primary parser for .%s failed (%s); attempting fallback", ext, exc)
                if ext == "pdf":
                    return self._extract_pdf_with_fitz(raw_bytes)

        if ext in _IMAGE_EXTENSIONS:
            return self._extract_image_ocr(raw_bytes)

        if ext in _TEXT_EXTENSIONS or (mime and mime.lower().startswith("text/")):
            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                text = raw_bytes.decode("latin-1", errors="replace")
            return ExtractedDocument(
                extracted_text=text,
                page_count=1,
                tables=[],
                character_count=len(text),
                metadata={"format": ext or "TEXT"},
            )

        # Last-resort UTF-8 probe if mostly printable
        try:
            decoded = raw_bytes.decode("utf-8")
            printable = sum(1 for ch in decoded[:1024] if ch.isprintable() or ch in "\r\n\t")
            if decoded and printable / max(1, min(len(decoded), 1024)) > 0.85:
                return ExtractedDocument(
                    extracted_text=decoded,
                    page_count=1,
                    tables=[],
                    character_count=len(decoded),
                    metadata={"format": "TEXT_FALLBACK"},
                )
        except UnicodeDecodeError:
            pass

        return ExtractedDocument(
            extracted_text="",
            page_count=1,
            tables=[],
            character_count=0,
            metadata={"format": ext or "BINARY", "unextracted": True},
        )

    @staticmethod
    def _extract_pdf_with_fitz(raw_bytes: bytes) -> ExtractedDocument:
        import fitz  # pymupdf

        doc = fitz.open(stream=raw_bytes, filetype="pdf")
        try:
            pages = [page.get_text("text") or "" for page in doc]
            full = "\n\n".join(p.strip() for p in pages if p.strip())
            return ExtractedDocument(
                extracted_text=full,
                page_count=max(1, len(doc)),
                tables=[],
                character_count=len(full),
                metadata={"format": "PDF_FITZ"},
            )
        finally:
            doc.close()

    @staticmethod
    def _extract_image_ocr(raw_bytes: bytes) -> ExtractedDocument:
        try:
            import cv2
            import numpy as np
            import pytesseract

            arr = np.frombuffer(raw_bytes, np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            if img is None:
                return ExtractedDocument(extracted_text="", page_count=1, tables=[], character_count=0, metadata={"format": "IMAGE"})
            text = pytesseract.image_to_string(img) or ""
            return ExtractedDocument(
                extracted_text=text.strip(),
                page_count=1,
                tables=[],
                character_count=len(text.strip()),
                metadata={"format": "IMAGE_OCR"},
            )
        except Exception as exc:
            logger.debug("Image OCR unavailable (%s)", exc)
            return ExtractedDocument(
                extracted_text="",
                page_count=1,
                tables=[],
                character_count=0,
                metadata={"format": "IMAGE", "ocr_unavailable": True},
            )
