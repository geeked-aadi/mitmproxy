"""Security validation for document uploads (M10).

Validates MIME types, extensions, magic byte signatures, protects against ZIP bombs,
macros, path traversal, and corrupted payloads.
"""

import io
import logging
import os
import re
from typing import Set, Tuple
import zipfile

from config import settings

logger = logging.getLogger("privacy_gateway.documents.validator")

# Maximum upload size (10 MB default)
MAX_UPLOAD_SIZE_BYTES = settings.max_upload_size_bytes

# Maximum uncompressed expansion for zip archives (50 MB)
MAX_UNCOMPRESSED_ZIP_BYTES = 50 * 1024 * 1024

# Maximum compression ratio for zip bomb protection
MAX_COMPRESSION_RATIO = 100.0

# Allowed file extensions
ALLOWED_EXTENSIONS: Set[str] = {
    "pdf",
    "docx",
    "xlsx",
    "csv",
    "json",
    "txt",
}

# Accepted MIME types
ALLOWED_MIME_TYPES: Set[str] = {
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "text/csv",
    "text/plain",
    "application/json",
    "application/octet-stream",  # Often sent by browsers for binary formats
}

# Dangerous macro signatures inside Office OpenXML archives
MACRO_INDICATOR_PATHS = {
    "vbaproject.bin",
    "word/vbaproject.bin",
    "xl/vbaproject.bin",
}

# Disallowed binary control chars for text formats (null byte through backspace, etc.)
_BINARY_CONTROL_CHARS = set(range(0, 9)) | {11, 12} | set(range(14, 32))


class FileValidationError(ValueError):
    """Raised when an uploaded file fails security or format validation."""


def sanitize_filename(raw_filename: str) -> str:
    """Sanitize original filename to prevent path traversal and script injection."""
    if not raw_filename or not raw_filename.strip():
        return "unnamed_document"

    # Normalize both forward and backward slashes portably across platforms
    normalized = raw_filename.replace("\\", "/").strip()
    base_name = normalized.split("/")[-1].strip()
    # Remove leading dots or null bytes
    base_name = re.sub(r"^\.+", "", base_name)
    # Restrict characters to safe alphanumerics, underscores, dashes, spaces, and periods
    safe_name = re.sub(r"[^a-zA-Z0-9_\-\. ]", "_", base_name)
    # Ensure reasonable length
    if len(safe_name) > 100:
        stem, ext = os.path.splitext(safe_name)
        safe_name = stem[:90] + ext
    return safe_name or "document"


def get_file_extension(filename: str) -> str:
    """Extract lowercased extension without leading period."""
    _, ext = os.path.splitext(filename)
    return ext.lstrip(".").lower()


def validate_file_metadata(
    filename: str,
    content_type: str,
    file_size_bytes: int,
) -> str:
    """Validate extension, MIME header, and size limit before reading full content."""
    if file_size_bytes > MAX_UPLOAD_SIZE_BYTES:
        raise FileValidationError(
            f"File size ({file_size_bytes} bytes) exceeds maximum permitted limit ({MAX_UPLOAD_SIZE_BYTES} bytes)."
        )

    ext = get_file_extension(filename)
    if not ext or ext not in ALLOWED_EXTENSIONS:
        raise FileValidationError(
            f"Unsupported file extension '.{ext}'. Allowed formats: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        )

    # Normalize content_type
    clean_mime = (content_type or "").split(";")[0].strip().lower()
    if clean_mime and clean_mime not in ALLOWED_MIME_TYPES:
        raise FileValidationError(f"Unsupported MIME type '{clean_mime}'.")

    return ext


def validate_magic_bytes_and_structure(file_bytes: bytes, extension: str) -> None:
    """Verify file signatures and internal integrity based on format."""
    if not file_bytes:
        raise FileValidationError("Uploaded file is empty (0 bytes).")

    ext = extension.lower()

    if ext == "pdf":
        _validate_pdf_signature(file_bytes)
    elif ext in {"docx", "xlsx"}:
        _validate_ooxml_archive(file_bytes, ext)
    elif ext in {"csv", "json", "txt"}:
        _validate_text_structure(file_bytes, ext)
    else:
        raise FileValidationError(f"Unsupported format '{ext}'.")


def _validate_pdf_signature(file_bytes: bytes) -> None:
    """Verify standard %PDF- header."""
    header = file_bytes[:1024]
    if b"%PDF-" not in header:
        raise FileValidationError("Invalid PDF signature: missing '%PDF-' header.")


def _validate_ooxml_archive(file_bytes: bytes, extension: str) -> None:
    """Verify OOXML zip header, check for zip bombs, macros, and proper schema files."""
    if not file_bytes.startswith(b"PK\x03\x04"):
        raise FileValidationError(f"Invalid {extension.upper()} file signature (missing PK ZIP header).")

    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
            total_uncompressed = 0
            compressed_total = max(len(file_bytes), 1)

            namelist = [name.lower() for name in zf.namelist()]

            # Reject macro-enabled files
            for name in namelist:
                for macro_path in MACRO_INDICATOR_PATHS:
                    if macro_path in name:
                        raise FileValidationError(
                            f"Macro-enabled Office documents are prohibited (detected '{name}')."
                        )

            # Validate against zip bombs
            for info in zf.infolist():
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_UNCOMPRESSED_ZIP_BYTES:
                    raise FileValidationError(
                        f"Decompression bomb detected: uncompressed size exceeds {MAX_UNCOMPRESSED_ZIP_BYTES} bytes."
                    )

            ratio = total_uncompressed / compressed_total
            if ratio > MAX_COMPRESSION_RATIO:
                raise FileValidationError(
                    f"Decompression bomb detected: compression ratio {ratio:.1f}:1 exceeds safety threshold."
                )

            # Verify OOXML structure
            has_content_types = "[content_types].xml" in namelist
            if not has_content_types:
                raise FileValidationError(f"Corrupted {extension.upper()}: missing [Content_Types].xml.")

            if extension == "docx":
                if not any("word/" in name for name in namelist):
                    raise FileValidationError("Corrupted DOCX: missing word/ directory or document part.")
            elif extension == "xlsx":
                if not any("xl/" in name for name in namelist):
                    raise FileValidationError("Corrupted XLSX: missing xl/ directory or workbook part.")

    except zipfile.BadZipFile as exc:
        raise FileValidationError(f"Corrupted or invalid ZIP archive for {extension.upper()}: {exc}") from exc


def _validate_text_structure(file_bytes: bytes, extension: str) -> None:
    """Validate encoding and check for illegal binary control characters in text formats."""
    # Attempt UTF-8 decode
    try:
        decoded = file_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            decoded = file_bytes.decode("latin-1")
        except UnicodeDecodeError as exc:
            raise FileValidationError(f"Failed to decode {extension.upper()} text: invalid character encoding.") from exc

    # Check for binary control codes (e.g. null bytes)
    sample = file_bytes[:4096]
    for b in sample:
        if b in _BINARY_CONTROL_CHARS:
            raise FileValidationError(
                f"Binary control character (byte {b}) detected in text format '{extension.upper()}'."
            )

    if extension == "json":
        import json
        try:
            parsed = json.loads(decoded)
            if not isinstance(parsed, (dict, list)):
                raise FileValidationError("JSON payload must be a top-level object or array.")
        except json.JSONDecodeError as exc:
            raise FileValidationError(f"Malformed JSON syntax: {exc}") from exc
