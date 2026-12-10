"""Request-scoped in-memory secure token vault storing encrypted ciphertext only.

Note:
    This in-memory vault is temporary for Milestone 3 and does not persist across
    application restarts. It is designed to be swapped for persistent encrypted
    storage in a later milestone if required.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import threading
from typing import Dict, Optional


@dataclass(frozen=True)
class VaultRecord:
    """Encrypted mapping record isolated by request_id and optional enterprise_id."""

    request_id: str
    ciphertext: bytes
    created_at: datetime
    expires_at: datetime
    enterprise_id: Optional[str] = None


class InMemoryTokenVault:
    """Thread-safe in-memory vault storing only Fernet-encrypted mapping records."""

    def __init__(self, default_ttl_seconds: int = 900) -> None:
        if default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive.")
        self._default_ttl_seconds = default_ttl_seconds
        self._records: Dict[str, VaultRecord] = {}
        self._lock = threading.Lock()

    def store(
        self,
        request_id: str,
        ciphertext: bytes,
        ttl_seconds: Optional[int] = None,
        enterprise_id: Optional[str] = None,
    ) -> VaultRecord:
        """Store encrypted ciphertext for a single request_id (optionally tenant-scoped)."""
        if not request_id or not request_id.strip():
            raise ValueError("request_id must not be empty.")
        if not isinstance(ciphertext, (bytes, bytearray)) or not ciphertext:
            raise ValueError("ciphertext must be non-empty bytes.")

        ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl_seconds
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive.")

        now = datetime.now(timezone.utc)
        record = VaultRecord(
            request_id=request_id,
            ciphertext=bytes(ciphertext),
            created_at=now,
            expires_at=now + timedelta(seconds=ttl),
            enterprise_id=enterprise_id,
        )
        with self._lock:
            self._purge_expired_locked(now)
            self._records[request_id] = record
        return record

    def get(self, request_id: str, enterprise_id: Optional[str] = None) -> VaultRecord:
        """Retrieve an unexpired encrypted record by request_id, enforcing tenant isolation."""
        now = datetime.now(timezone.utc)
        with self._lock:
            self._purge_expired_locked(now)
            record = self._records.get(request_id)
            if record is None:
                raise KeyError(f"No active vault record found for request_id '{request_id}'.")
            if record.enterprise_id is not None and enterprise_id != record.enterprise_id:
                raise PermissionError("Cross-tenant vault mapping access is forbidden.")
            return record

    def delete(self, request_id: str) -> bool:
        """Safely delete a vault record by request_id."""
        with self._lock:
            return self._records.pop(request_id, None) is not None

    def cleanup_expired(self) -> int:
        """Remove all expired records and return the number removed."""
        now = datetime.now(timezone.utc)
        with self._lock:
            return self._purge_expired_locked(now)

    def count(self) -> int:
        """Return number of active (non-expired) records."""
        now = datetime.now(timezone.utc)
        with self._lock:
            self._purge_expired_locked(now)
            return len(self._records)

    def _purge_expired_locked(self, now: datetime) -> int:
        expired_ids = [
            req_id for req_id, rec in self._records.items() if rec.expires_at <= now
        ]
        for req_id in expired_ids:
            del self._records[req_id]
        return len(expired_ids)
