"""Coordinates Fernet encryption and request-scoped vault storage for PII mappings."""

import logging
from typing import Dict, Optional

from security.encryption import MappingEncryptor
from security.secure_storage import InMemoryTokenVault, VaultRecord

logger = logging.getLogger("privacy_gateway.mapping_manager")


class MappingManager:
    """Encrypts request mappings before storage and decrypts them only on authorized lookup."""

    def __init__(self, encryptor: MappingEncryptor, vault: InMemoryTokenVault) -> None:
        self._encryptor = encryptor
        self._vault = vault

    def store_mapping(
        self,
        request_id: str,
        mapping: Dict[str, str],
        ttl_seconds: Optional[int] = None,
        enterprise_id: Optional[str] = None,
    ) -> VaultRecord:
        """Encrypt placeholder-to-original mapping and store ciphertext in the vault."""
        ciphertext = self._encryptor.encrypt_mapping(mapping)
        record = self._vault.store(
            request_id=request_id,
            ciphertext=ciphertext,
            ttl_seconds=ttl_seconds,
            enterprise_id=enterprise_id,
        )
        logger.info(
            "Encrypted mapping stored | request_id=%s | token_count=%d",
            request_id,
            len(mapping),
        )
        return record

    def retrieve_mapping(self, request_id: str, enterprise_id: Optional[str] = None) -> Dict[str, str]:
        """Retrieve and decrypt the mapping for a specific request_id (with tenant isolation)."""
        record = self._vault.get(request_id, enterprise_id=enterprise_id)
        return self._encryptor.decrypt_mapping(record.ciphertext)

    def delete_mapping(self, request_id: str) -> bool:
        """Delete a mapping record from the vault."""
        return self._vault.delete(request_id)

    def cleanup_expired(self) -> int:
        """Purge expired vault records."""
        return self._vault.cleanup_expired()
