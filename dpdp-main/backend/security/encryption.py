"""Fernet symmetric encryption for serialized PII-to-placeholder mappings."""

import json
from typing import Dict, Union

from cryptography.fernet import Fernet, InvalidToken


class MappingEncryptor:
    """Encrypts and decrypts placeholder-to-original mappings using Fernet."""

    def __init__(self, fernet_key: Union[bytes, str]) -> None:
        key_bytes = fernet_key.encode("utf-8") if isinstance(fernet_key, str) else fernet_key
        try:
            self._fernet = Fernet(key_bytes)
        except Exception as exc:
            raise ValueError("Invalid Fernet key provided to MappingEncryptor.") from exc

    def encrypt_mapping(self, mapping: Dict[str, str]) -> bytes:
        """Serialize mapping as JSON and encrypt to Fernet ciphertext."""
        serialized = json.dumps(mapping, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return self._fernet.encrypt(serialized)

    def decrypt_mapping(self, ciphertext: bytes) -> Dict[str, str]:
        """Decrypt Fernet ciphertext and deserialize mapping safely."""
        if not isinstance(ciphertext, (bytes, bytearray)) or not ciphertext:
            raise ValueError("Ciphertext must be non-empty bytes.")
        try:
            plaintext_bytes = self._fernet.decrypt(bytes(ciphertext))
            data = json.loads(plaintext_bytes.decode("utf-8"))
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt mapping: invalid or corrupted ciphertext.") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Decrypted mapping payload is malformed.") from exc

        if not isinstance(data, dict):
            raise ValueError("Decrypted mapping must be a JSON object.")
        return {str(k): str(v) for k, v in data.items()}
