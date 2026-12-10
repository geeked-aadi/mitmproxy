"""FastAPI router for Enterprise self-service access requests and permissions."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status

from auth.access_service import (
    AccessControlService,
    AccessRequestRecord,
    EnterprisePermissionRecord,
)
from auth.auth_service import UserRecord
from auth.dependencies import get_access_service, require_enterprise_any_status
from schemas.access_schema import (
    AccessRequestCreate,
    AccessRequestListResponse,
    AccessRequestResponse,
    EnterprisePermissionResponse,
)

router = APIRouter(prefix="/api/enterprise", tags=["Enterprise Access"])


def to_access_request_response(rec: AccessRequestRecord) -> AccessRequestResponse:
    return AccessRequestResponse(
        request_id=rec.request_id,
        enterprise_id=rec.enterprise_id,
        purpose=rec.purpose,
        requested_entities=list(rec.requested_entities),
        requested_actions=dict(rec.requested_actions),
        justification=rec.justification,
        status=rec.status,
        reviewed_by=rec.reviewed_by,
        review_notes=rec.review_notes,
        reviewed_at=rec.reviewed_at,
        created_at=rec.created_at,
    )


def to_permission_response(rec: EnterprisePermissionRecord) -> EnterprisePermissionResponse:
    return EnterprisePermissionResponse(
        permission_id=rec.permission_id,
        enterprise_id=rec.enterprise_id,
        purpose=rec.purpose,
        entity_type=rec.entity_type,
        permitted_action=rec.permitted_action,
        granted_by=rec.granted_by,
        granted_at=rec.granted_at,
        permission_status=rec.permission_status,
        source_request_id=rec.source_request_id,
    )


@router.post(
    "/access-requests",
    response_model=AccessRequestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def submit_access_request(
    payload: AccessRequestCreate,
    current_user: UserRecord = Depends(require_enterprise_any_status),
    access_service: AccessControlService = Depends(get_access_service),
) -> AccessRequestResponse:
    """Submit a new access request bound to the authenticated enterprise account."""
    record = access_service.create_access_request(
        enterprise_id=current_user.user_id,
        purpose=payload.purpose.value,
        requested_entities=payload.requested_entities,
        requested_actions={k: v.value for k, v in payload.requested_actions.items()},
        justification=payload.justification,
    )
    return to_access_request_response(record)


@router.get("/access-requests", response_model=AccessRequestListResponse)
async def list_own_access_requests(
    current_user: UserRecord = Depends(require_enterprise_any_status),
    access_service: AccessControlService = Depends(get_access_service),
) -> AccessRequestListResponse:
    """List access requests belonging strictly to the authenticated enterprise."""
    records = access_service.list_enterprise_requests(current_user.user_id)
    return AccessRequestListResponse(
        success=True,
        total=len(records),
        requests=[to_access_request_response(r) for r in records],
    )


@router.get("/access-requests/{request_id}", response_model=AccessRequestResponse)
async def get_own_access_request(
    request_id: str,
    current_user: UserRecord = Depends(require_enterprise_any_status),
    access_service: AccessControlService = Depends(get_access_service),
) -> AccessRequestResponse:
    """Retrieve a single access request if owned by the authenticated enterprise."""
    record = access_service.get_request_by_id(request_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Access request not found.",
        )
    if record.enterprise_id != current_user.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant access to another enterprise's access request is forbidden.",
        )
    return to_access_request_response(record)


@router.get("/permissions", response_model=List[EnterprisePermissionResponse])
async def list_own_permissions(
    current_user: UserRecord = Depends(require_enterprise_any_status),
    access_service: AccessControlService = Depends(get_access_service),
) -> List[EnterprisePermissionResponse]:
    """List active approved permissions for the authenticated enterprise."""
    perms = access_service.get_active_permissions(current_user.user_id)
    return [to_permission_response(p) for p in perms]
