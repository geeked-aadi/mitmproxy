"""Reusable FastAPI authentication and role-based authorization dependencies (M9.2.1)."""

from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from auth.access_service import AccessControlService
from auth.auth_service import AuthService, UserRecord
from auth.jwt_handler import JWTConfigurationError, JWTValidationError

_bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    bearerFormat="JWT",
    description="Enter the JWT access token returned by POST /api/auth/login.",
    auto_error=False,
)
_auth_service: Optional[AuthService] = None
_access_service: Optional[AccessControlService] = None


def set_auth_service(service: Optional[AuthService]) -> None:
    """Register the active AuthService singleton during FastAPI lifespan."""
    global _auth_service
    _auth_service = service


def set_access_service(service: Optional[AccessControlService]) -> None:
    """Register the active AccessControlService singleton during FastAPI lifespan."""
    global _access_service
    _access_service = service


def get_auth_service(request: Request = None) -> AuthService:
    """Return initialized AuthService from app.state or fallback singleton."""
    if request is not None:
        state_service = getattr(request.app.state, "auth_service", None)
        if state_service is not None:
            return state_service
    if _auth_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is not initialized.",
        )
    return _auth_service


def get_access_service(request: Request = None) -> AccessControlService:
    """Return initialized AccessControlService from app.state or fallback singleton."""
    if request is not None:
        state_service = getattr(request.app.state, "access_service", None)
        if state_service is not None:
            return state_service
    if _access_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Access control service is not initialized.",
        )
    return _access_service


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
    auth_service: AuthService = Depends(get_auth_service),
) -> UserRecord:
    """Validate Bearer JWT and return the active UserRecord (PENDING or APPROVED)."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = auth_service.jwt_handler.decode_access_token(credentials.credentials)
    except JWTConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication configuration error.",
        ) from exc
    except JWTValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user_id = str(claims.get("sub", ""))
    user = auth_service.get_user_by_id(user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if user.account_status not in ("PENDING", "APPROVED"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is '{user.account_status}' and not permitted to access this resource.",
        )

    return user


def require_approved_user(current_user: UserRecord = Depends(get_current_user)) -> UserRecord:
    """Require an authenticated user whose account_status is APPROVED."""
    if current_user.account_status != "APPROVED":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is '{current_user.account_status}' and not permitted to access this resource.",
        )
    return current_user


def require_admin(current_user: UserRecord = Depends(require_approved_user)) -> UserRecord:
    """Require authenticated APPROVED user with ADMIN role."""
    if current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return current_user


def require_enterprise(current_user: UserRecord = Depends(require_approved_user)) -> UserRecord:
    """Require authenticated APPROVED user with ENTERPRISE role."""
    if current_user.role != "ENTERPRISE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Enterprise account privileges required.",
        )
    return current_user


def require_enterprise_any_status(current_user: UserRecord = Depends(get_current_user)) -> UserRecord:
    """Require authenticated ENTERPRISE user (PENDING or APPROVED) for self-service access requests."""
    if current_user.role != "ENTERPRISE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Enterprise account privileges required.",
        )
    return current_user
