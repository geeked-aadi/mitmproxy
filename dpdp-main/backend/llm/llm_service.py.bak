"""LLM orchestration and sanitized outbound payload audit capture (Milestones 4 & 5)."""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import threading
from typing import Dict, Optional, Tuple

from llm.base_provider import BaseLLMProvider

logger = logging.getLogger("privacy_gateway.llm_service")


@dataclass(frozen=True)
class OutboundPayloadRecord:
    """Safe audit record of the exact sanitized prompt submitted to the active LLM provider.

    Never stores original user input, plaintext PII mappings, encryption keys,
    Gemini API keys, or Fernet ciphertext.
    """

    request_id: str
    model: str
    sanitized_prompt: str
    timestamp: datetime
    tokenization_status: str
    llm_status: str
    provider: str = "gemini"


class OutboundAuditStore:
    """Temporary in-memory request-scoped store for outbound sanitized payload evidence.

    Note:
        In-memory storage is temporary for Milestones 4–5 and does not persist across
        server restarts. Persistent SQLite audit logging is scheduled for Milestone 7.
    """

    def __init__(self) -> None:
        self._records: Dict[str, OutboundPayloadRecord] = {}
        self._lock = threading.Lock()

    def save(self, record: OutboundPayloadRecord) -> None:
        with self._lock:
            self._records[record.request_id] = record

    def get(self, request_id: str) -> Optional[OutboundPayloadRecord]:
        with self._lock:
            return self._records.get(request_id)

    def count(self) -> int:
        with self._lock:
            return len(self._records)


class LLMService:
    """Coordinates sanitized outbound LLM calls and outbound payload audit capture."""

    def __init__(
        self,
        client: BaseLLMProvider,
        audit_store: Optional[OutboundAuditStore] = None,
    ) -> None:
        self._client = client
        self.audit_store = audit_store or OutboundAuditStore()

    @property
    def provider_name(self) -> str:
        return str(getattr(self._client, "provider_name", "gemini"))

    @property
    def model_name(self) -> str:
        return self._client.model_name

    @property
    def is_configured(self) -> bool:
        return self._client.is_configured

    def generate(
        self,
        request_id: str,
        sanitized_prompt: str,
        tokenization_status: str = "completed",
    ) -> Tuple[str, OutboundPayloadRecord]:
        """Submit ONLY sanitized_prompt to the configured provider and capture outbound payload."""
        now = datetime.now(timezone.utc)
        provider = self.provider_name
        pending_record = OutboundPayloadRecord(
            request_id=request_id,
            model=self._client.model_name,
            sanitized_prompt=sanitized_prompt,
            timestamp=now,
            tokenization_status=tokenization_status,
            llm_status="pending",
            provider=provider,
        )
        self.audit_store.save(pending_record)

        try:
            response_text = self._client.generate_content(sanitized_prompt)
            completed_record = OutboundPayloadRecord(
                request_id=request_id,
                model=self._client.model_name,
                sanitized_prompt=sanitized_prompt,
                timestamp=now,
                tokenization_status=tokenization_status,
                llm_status="completed",
                provider=provider,
            )
            self.audit_store.save(completed_record)
            logger.info(
                "LLM generation completed | request_id=%s | provider=%s | model=%s | prompt_len=%d",
                request_id,
                provider,
                self._client.model_name,
                len(sanitized_prompt),
            )
            return response_text, completed_record
        except Exception:
            failed_record = OutboundPayloadRecord(
                request_id=request_id,
                model=self._client.model_name,
                sanitized_prompt=sanitized_prompt,
                timestamp=now,
                tokenization_status=tokenization_status,
                llm_status="failed",
                provider=provider,
            )
            self.audit_store.save(failed_record)
            raise
