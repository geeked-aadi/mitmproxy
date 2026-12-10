"""Signed JWT creation and strict verification (never reuses TOKEN_VAULT_KEY)."""

from datetime import datetime, timedelta, timezone
import os
from typing import Any, Dict, Optional

import jwt
from jwt import InvalidTokenError

from config import settings

_SUPPORTED_ALGORITHMS = ("HS256",)


class JWTConfigurationError(RuntimeError):
    """Raised when JWT_SECRET_KEY or algorithm configuration is missing or invalid."""


class JWTValidationError(ValueError):
    """Raised when an access token is missing, expired, malformed, or uses an invalid algorithm."""


class JWTHandler:
    """Handles HS256 JWT signing and strict verification."""

    ENV_VAR_NAME = "JWT_SECRET_KEY"

    def __init__(
        self,
        secret_key: Optional[str] = None,
        algorithm: Optional[str] = None,
        expire_minutes: Optional[int] = None,
    ) -> None:
        raw_secret = (
            secret_key
            if secret_key is not None
            else os.getenv(self.ENV_VAR_NAME, settings.jwt_secret_key)
        ).strip()
        if not raw_secret or len(raw_secret) < 32:
            raise JWTConfigurationError(
                f"Missing or weak '{self.ENV_VAR_NAME}' (minimum 32 characters required). "
                "Generate a dedicated key separate from TOKEN_VAULT_KEY."
            )

        vault_key = os.getenv("TOKEN_VAULT_KEY", "").strip()
        if vault_key and raw_secret == vault_key:
            raise JWTConfigurationError(
                "JWT_SECRET_KEY must not reuse TOKEN_VAULT_KEY."
            )

        algo = (
            algorithm
            if algorithm is not None
            else os.getenv("JWT_ALGORITHM", settings.jwt_algorithm)
        ).strip().upper()
        if algo not in _SUPPORTED_ALGORITHMS:
            raise JWTConfigurationError(f"Unsupported JWT algorithm '{algo}'.")

        self._secret_key = raw_secret
        self.algorithm = algo
        self.expire_minutes = (
            expire_minutes
            if expire_minutes is not None
            else int(os.getenv("JWT_EXPIRE_MINUTES", str(settings.jwt_expire_minutes)))
        )

    def create_access_token(
        self,
        user_id: str,
        email: str,
        role: str,
        expires_minutes: Optional[int] = None,
    ) -> str:
        """Issue a signed JWT access token with explicit iat and exp claims."""
        ttl_minutes = expires_minutes if expires_minutes is not None else self.expire_minutes
        now = datetime.now(timezone.utc)
        payload = {
            "sub": user_id,
            "email": email,
            "role": role,
            "iat": now,
            "exp": now + timedelta(minutes=ttl_minutes),
        }
        return jwt.encode(payload, self._secret_key, algorithm=self.algorithm)

    def decode_access_token(self, token: str) -> Dict[str, Any]:
        """Verify JWT signature, algorithm, and expiration strictly."""
        if not token or not token.strip():
            raise JWTValidationError("Access token must not be empty.")
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") not in _SUPPORTED_ALGORITHMS:
                raise JWTValidationError("Unsupported JWT signing algorithm.")
            decoded = jwt.decode(
                token,
                self._secret_key,
                algorithms=list(_SUPPORTED_ALGORITHMS),
                options={"require": ["sub", "role", "exp", "iat"]},
            )
            return dict(decoded)
        except JWTValidationError:
            raise
        except InvalidTokenError as exc:
            raise JWTValidationError("Invalid or expired access token.") from exc
