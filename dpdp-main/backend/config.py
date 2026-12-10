"""Application configuration and secure logging setup for the Privacy Gateway."""

import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
from typing import List

from dotenv import load_dotenv
from pydantic import BaseModel, Field

# Resolve backend root directory
BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent

os.environ.setdefault("HF_HUB_OFFLINE", "1")

# Load .env if present (never log or expose its values)
load_dotenv(PROJECT_ROOT / ".env")
load_dotenv(BACKEND_DIR / ".env")


def _parse_csv_env(var_name: str, default: str) -> List[str]:
    raw = os.getenv(var_name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


class Settings(BaseModel):
    """Runtime configuration loaded from environment variables with safe defaults."""

    app_name: str = Field(default_factory=lambda: os.getenv("APP_NAME", "MINEARENA PS-02 DPDP Privacy Gateway"))
    app_version: str = Field(default_factory=lambda: os.getenv("APP_VERSION", "0.1.0"))
    environment: str = Field(default_factory=lambda: os.getenv("ENVIRONMENT", "development"))

    host: str = Field(default_factory=lambda: os.getenv("HOST", "127.0.0.1"))
    port: int = Field(default_factory=lambda: int(os.getenv("PORT", "8000")))

    log_level: str = Field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO").upper())
    log_file: str = Field(default_factory=lambda: os.getenv("LOG_FILE", "logs/privacy_gateway.log"))

    cors_origins: List[str] = Field(
        default_factory=lambda: _parse_csv_env(
            "CORS_ORIGINS",
            "http://localhost:3000,http://localhost:5173,http://127.0.0.1:3000,http://127.0.0.1:5173",
        )
    )

    spacy_model: str = Field(default_factory=lambda: os.getenv("SPACY_MODEL", "en_core_web_sm"))
    min_confidence_score: float = Field(
        default_factory=lambda: float(os.getenv("MIN_CONFIDENCE_SCORE", "0.35"))
    )
    max_input_length: int = Field(
        default_factory=lambda: int(os.getenv("MAX_INPUT_LENGTH", "100000"))
    )

    gliner_model: str = Field(
        default_factory=lambda: os.getenv("GLINER_MODEL", "urchade/gliner_small-v2.1")
    )
    gliner_confidence_threshold: float = Field(
        default_factory=lambda: float(os.getenv("GLINER_CONFIDENCE_THRESHOLD", "0.50"))
    )
    gliner_labels: List[str] = Field(
        default_factory=lambda: _parse_csv_env("GLINER_LABELS", "person,address,location")
    )
    gliner_local_files_only: bool = Field(
        default_factory=lambda: os.getenv("GLINER_LOCAL_FILES_ONLY", "true").lower() == "true"
    )

    enable_tokenization: bool = Field(
        default_factory=lambda: os.getenv("ENABLE_TOKENIZATION", "true").lower() == "true"
    )
    token_vault_ttl_seconds: int = Field(
        default_factory=lambda: int(os.getenv("TOKEN_VAULT_TTL_SECONDS", "900"))
    )

    gemini_api_key: str = Field(
        default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip()
    )
    gemini_model: str = Field(
        default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip()
    )
    gemini_timeout_seconds: float = Field(
        default_factory=lambda: float(os.getenv("GEMINI_TIMEOUT_SECONDS", "60.0"))
    )
    gemini_max_retries: int = Field(
        default_factory=lambda: int(os.getenv("GEMINI_MAX_RETRIES", "2"))
    )
    gemini_retry_base_delay_seconds: float = Field(
        default_factory=lambda: float(os.getenv("GEMINI_RETRY_BASE_DELAY_SECONDS", "1.0"))
    )
    gemini_retry_max_delay_seconds: float = Field(
        default_factory=lambda: float(os.getenv("GEMINI_RETRY_MAX_DELAY_SECONDS", "10.0"))
    )

    llm_provider: str = Field(
        default_factory=lambda: os.getenv("LLM_PROVIDER", "gemini").strip().lower()
    )
    ollama_base_url: str = Field(
        default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip()
    )
    ollama_model: str = Field(
        default_factory=lambda: os.getenv("OLLAMA_MODEL", "qwen2.5:1.5b").strip()
    )
    ollama_timeout_seconds: float = Field(
        default_factory=lambda: float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "300.0"))
    )

    audit_db_path: str = Field(
        default_factory=lambda: os.getenv("AUDIT_DB_PATH", "data/audit_logs.db").strip()
    )
    audit_api_key: str = Field(
        default_factory=lambda: os.getenv("AUDIT_API_KEY", "").strip()
    )

    policy_file_path: str = Field(
        default_factory=lambda: os.getenv("POLICY_FILE_PATH", "policy/default_policies.json").strip()
    )
    policy_db_path: str = Field(
        default_factory=lambda: os.getenv("POLICY_DB_PATH", "data/policies.db").strip()
    )
    allow_raw_pii_to_llm: bool = Field(
        default_factory=lambda: os.getenv("ALLOW_RAW_PII_TO_LLM", "false").strip().lower() == "true"
    )

    auth_db_path: str = Field(
        default_factory=lambda: os.getenv("AUTH_DB_PATH", "data/auth.db").strip()
    )
    jwt_secret_key: str = Field(
        default_factory=lambda: os.getenv("JWT_SECRET_KEY", "").strip()
    )
    jwt_algorithm: str = Field(
        default_factory=lambda: os.getenv("JWT_ALGORITHM", "HS256").strip()
    )
    jwt_expire_minutes: int = Field(
        default_factory=lambda: int(os.getenv("JWT_EXPIRE_MINUTES", "60"))
    )

    voter_id_patterns: List[str] = Field(
        default_factory=lambda: _parse_csv_env(
            "VOTER_ID_PATTERNS",
            r"(?<![A-Z0-9])[A-Z]{3}[0-9]{7}(?![A-Z0-9])",
        )
    )

    max_upload_size_bytes: int = Field(
        default_factory=lambda: int(os.getenv("MAX_UPLOAD_SIZE_BYTES", str(10 * 1024 * 1024)))
    )
    documents_db_path: str = Field(
        default_factory=lambda: os.getenv("DOCUMENTS_DB_PATH", "data/documents.db").strip()
    )
    allowed_document_extensions: List[str] = Field(
        default_factory=lambda: _parse_csv_env("ALLOWED_DOCUMENT_EXTENSIONS", "pdf,docx,xlsx,csv,json,txt")
    )



settings = Settings()


def configure_logging() -> logging.Logger:
    """Configure application logging without logging raw document text or PII."""
    log_path = Path(settings.log_file)
    if not log_path.is_absolute():
        log_path = BACKEND_DIR / log_path
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("privacy_gateway")
    logger.setLevel(getattr(logging, settings.log_level, logging.INFO))

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    logger.propagate = False

    return logger
