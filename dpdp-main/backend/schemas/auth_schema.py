"""Pydantic request and response schemas for authentication endpoints (M9.2.1)."""

from pydantic import BaseModel, ConfigDict, Field, field_validator


class RegisterRequest(BaseModel):
    """Public enterprise registration payload (forbids role or status injection)."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=254, description="Enterprise account email.")
    password: str = Field(..., min_length=8, max_length=128, description="Strong account password.")

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "@" not in cleaned or "." not in cleaned.split("@")[-1]:
            raise ValueError("Invalid email address format.")
        return cleaned


class LoginRequest(BaseModel):
    """Login request payload."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class UserPublicResponse(BaseModel):
    """Public user representation (never exposes password hashes or secrets)."""

    user_id: str
    email: str
    role: str
    account_status: str
    created_at: str


class TokenResponse(BaseModel):
    """JWT access token response returned upon eligible account login."""

    access_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    user: UserPublicResponse
