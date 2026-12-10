"""FastAPI router for Admin enterprise management and access request approvals."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from auth.access_service import (
    AccessControlService,
    AccessRequestConflictError,
    AccessRequestNotFoundError,
    SelfApprovalForbiddenError,
)
from auth.auth_service import AuthService, UserRecord
from auth.dependencies import get_access_service, get_auth_service, require_admin
from auth.enterprise_router import to_access_request_response, to_permission_response
from schemas.access_schema import (
    AccessRequestListResponse,
    AccessRequestResponse,
    AdminEnterpriseListResponse,
    AdminEnterpriseSummary,
    ApprovalDecisionResponse,
    ApproveAccessRequestBody,
    RejectAccessRequestBody,
)

router = APIRouter(prefix="/api/admin", tags=["Admin Access Management"])


@router.get("/enterprises", response_model=AdminEnterpriseListResponse)
async def list_enterprises(
    _admin: UserRecord = Depends(require_admin),
    auth_service: AuthService = Depends(get_auth_service),
    access_service: AccessControlService = Depends(get_access_service),
) -> AdminEnterpriseListResponse:
    """List all registered enterprise accounts and active permission counts."""
    enterprises = auth_service.list_enterprises()
    perm_counts = access_service.count_active_permissions_by_enterprise()
    summaries = [
        AdminEnterpriseSummary(
            user_id=ent.user_id,
            email=ent.email,
            role=ent.role,
            account_status=ent.account_status,
            created_at=ent.created_at,
            active_permission_count=perm_counts.get(ent.user_id, 0),
        )
        for ent in enterprises
    ]
    return AdminEnterpriseListResponse(
        success=True,
        total=len(summaries),
        enterprises=summaries,
    )


@router.get("/access-requests", response_model=AccessRequestListResponse)
async def list_all_access_requests(
    status_filter: Optional[str] = Query(
        default=None,
        alias="status",
        description="Optional filter: PENDING, APPROVED, or REJECTED.",
    ),
    _admin: UserRecord = Depends(require_admin),
    access_service: AccessControlService = Depends(get_access_service),
) -> AccessRequestListResponse:
    """Admin endpoint to list all enterprise access requests."""
    normalized_status: Optional[str] = None
    if status_filter is not None:
        normalized_status = status_filter.strip().upper()
        if normalized_status not in ("PENDING", "APPROVED", "REJECTED"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid status filter. Allowed: PENDING, APPROVED, REJECTED.",
            )
    records = access_service.list_all_requests(status_filter=normalized_status)
    return AccessRequestListResponse(
        success=True,
        total=len(records),
        requests=[to_access_request_response(r) for r in records],
    )


@router.get("/access-requests/{request_id}", response_model=AccessRequestResponse)
async def get_access_request_admin(
    request_id: str,
    _admin: UserRecord = Depends(require_admin),
    access_service: AccessControlService = Depends(get_access_service),
) -> AccessRequestResponse:
    """Admin endpoint to inspect any enterprise access request."""
    record = access_service.get_request_by_id(request_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Access request not found.",
        )
    return to_access_request_response(record)


@router.post(
    "/access-requests/{request_id}/approve",
    response_model=ApprovalDecisionResponse,
)
async def approve_access_request(
    request_id: str,
    payload: Optional[ApproveAccessRequestBody] = None,
    admin: UserRecord = Depends(require_admin),
    access_service: AccessControlService = Depends(get_access_service),
) -> ApprovalDecisionResponse:
    """Approve an enterprise access request and atomically grant tenant-scoped permissions."""
    approved_actions = (
        {k: v.value for k, v in payload.approved_actions.items()}
        if payload is not None and payload.approved_actions is not None
        else None
    )
    review_notes = payload.review_notes if payload is not None else None
    try:
        updated_req, granted_perms = access_service.approve_request(
            request_id=request_id,
            admin_user_id=admin.user_id,
            approved_actions=approved_actions,
            review_notes=review_notes,
        )
        return ApprovalDecisionResponse(
            success=True,
            access_request=to_access_request_response(updated_req),
            granted_permissions=[to_permission_response(p) for p in granted_perms],
        )
    except AccessRequestNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except SelfApprovalForbiddenError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except AccessRequestConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post(
    "/access-requests/{request_id}/reject",
    response_model=ApprovalDecisionResponse,
)
async def reject_access_request(
    request_id: str,
    payload: RejectAccessRequestBody,
    admin: UserRecord = Depends(require_admin),
    access_service: AccessControlService = Depends(get_access_service),
) -> ApprovalDecisionResponse:
    """Reject an enterprise access request with a recorded reason (grants zero permissions)."""
    try:
        updated_req = access_service.reject_request(
            request_id=request_id,
            admin_user_id=admin.user_id,
            reason=payload.reason,
        )
        return ApprovalDecisionResponse(
            success=True,
            access_request=to_access_request_response(updated_req),
            granted_permissions=[],
        )
    except AccessRequestNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except SelfApprovalForbiddenError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except AccessRequestConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
