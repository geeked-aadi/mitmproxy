"""Fernet key loading and startup validation (never hardcodes or logs keys)."""

import os
from typing import Optional

from cryptography.fernet import Fernet


class KeyManager:
    """Loads and validates the persistent Fernet key from environment configuration."""

    ENV_VAR_NAME = "TOKEN_VAULT_KEY"

    @classmethod
    def load_fernet_key(cls, raw_key: Optional[str] = None) -> bytes:
        """Load and validate a Fernet key from argument or TOKEN_VAULT_KEY env var."""
        key_str = raw_key if raw_key is not None else os.getenv(cls.ENV_VAR_NAME, "")
        key_str = key_str.strip()

        if not key_str:
            raise RuntimeError(
                f"Missing required environment variable '{cls.ENV_VAR_NAME}'. "
                "Generate one with: python -c \"from cryptography.fernet import Fernet; "
                "print(Fernet.generate_key().decode())\""
            )

        key_bytes = key_str.encode("utf-8")
        try:
            Fernet(key_bytes)
        except Exception as exc:
            raise ValueError(
                f"Invalid Fernet key in '{cls.ENV_VAR_NAME}'. "
                "Ensure it is a valid URL-safe base64-encoded 32-byte key."
            ) from exc

        return key_bytes
