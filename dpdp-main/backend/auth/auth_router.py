"""FastAPI authentication router: /api/auth/register, /api/auth/login, /api/auth/me."""

from fastapi import APIRouter, Depends, HTTPException, status

from auth.auth_service import (
    AccountNotEligibleError,
    AuthService,
    DuplicateEmailError,
    InvalidCredentialsError,
    UserRecord,
)
from auth.dependencies import get_auth_service, get_current_user
from auth.jwt_handler import JWTConfigurationError
from schemas.auth_schema import (
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserPublicResponse,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _to_public_user(user: UserRecord) -> UserPublicResponse:
    return UserPublicResponse(
        user_id=user.user_id,
        email=user.email,
        role=user.role,
        account_status=user.account_status,
        created_at=user.created_at,
    )


@router.post(
    "/register",
    response_model=UserPublicResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register_enterprise(
    payload: RegisterRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> UserPublicResponse:
    """Publicly register an ENTERPRISE account (always starts in PENDING status)."""
    try:
        user = auth_service.register_enterprise(email=payload.email, password=payload.password)
        return _to_public_user(user)
    except DuplicateEmailError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    """Authenticate an APPROVED user and issue a signed HS256 JWT access token."""
    try:
        user, token, expires_in = auth_service.authenticate(
            email=payload.email,
            password=payload.password,
        )
        return TokenResponse(
            access_token=token,
            token_type="bearer",
            expires_in_seconds=expires_in,
            user=_to_public_user(user),
        )
    except InvalidCredentialsError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc
    except AccountNotEligibleError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except JWTConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is not configured.",
        ) from exc


@router.get("/me", response_model=UserPublicResponse)
async def read_current_user(
    current_user: UserRecord = Depends(get_current_user),
) -> UserPublicResponse:
    """Return authenticated user profile (never exposes password hashes)."""
    return _to_public_user(current_user)
