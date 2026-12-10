"""Admin API router for dynamic processing purposes, custom entity detection, and configuration history."""

import logging
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status

from auth.auth_service import UserRecord
from auth.dependencies import require_admin
from policy.policy_models import (
    CustomEntityCreateRequest,
    CustomEntityResponse,
    CustomEntityUpdateRequest,
    DynamicPurposeCreateRequest,
    DynamicPurposeUpdateRequest,
    PolicyVersionHistoryResponse,
    PrivacyConfigOverviewResponse,
    PurposeSummaryResponse,
    RollbackRequest,
)
from policy.policy_service import PolicyService, STANDARD_ENTITIES

logger = logging.getLogger("privacy_gateway.policy.admin_router")

policy_admin_router = APIRouter(
    prefix="/api/admin/privacy-config",
    tags=["Dynamic Privacy Policy Governance"],
)

_policy_service: Optional[PolicyService] = None


def set_policy_service(service: Optional[PolicyService]) -> None:
    """Register the active PolicyService singleton."""
    global _policy_service
    _policy_service = service


def get_policy_service(request: Request = None) -> PolicyService:
    """Dependency resolver for PolicyService."""
    if request is not None:
        svc = getattr(request.app.state, "policy_service", None)
        if svc is not None:
            return svc
    if _policy_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Policy management service is not initialized.",
        )
    return _policy_service


# --------------------------------------------------------------------------
# Configuration Overview & Listing
# --------------------------------------------------------------------------
@policy_admin_router.get(
    "",
    response_model=PrivacyConfigOverviewResponse,
    summary="Get complete overview of active privacy configuration",
)
def get_privacy_config_overview(
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> PrivacyConfigOverviewResponse:
    """Retrieve active version, registered purposes, custom entities, and standard entity catalog."""
    config = policy_svc.get_active_policy_config()
    purposes = policy_svc.list_purposes()
    custom_entities = policy_svc.list_custom_entities()

    return PrivacyConfigOverviewResponse(
        active_version=config.policy_version,
        purposes=purposes,
        custom_entities=custom_entities,
        entities=custom_entities,
        standard_entities=STANDARD_ENTITIES,
        total_purposes=len(purposes),
        total_custom_entities=len(custom_entities),
        total_entities=len(custom_entities),
    )


# --------------------------------------------------------------------------
# Purpose Management Endpoints
# --------------------------------------------------------------------------
@policy_admin_router.get(
    "/purposes",
    response_model=List[PurposeSummaryResponse],
    summary="List all dynamic processing purposes",
)
def list_purposes(
    active_only: bool = False,
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> List[PurposeSummaryResponse]:
    """Retrieve full list of registered purposes."""
    return policy_svc.list_purposes(active_only=active_only)


@policy_admin_router.post(
    "/purposes",
    response_model=PurposeSummaryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new processing purpose",
)
def create_purpose(
    req: DynamicPurposeCreateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> PurposeSummaryResponse:
    """Register a new dynamic purpose with per-entity privacy actions."""
    try:
        created = policy_svc.create_purpose(admin_id=current_user.user_id, req=req)
        # Hot-reload in-memory policy engine
        if hasattr(request.app.state, "policy_engine"):
            request.app.state.policy_engine.update_config(policy_svc.get_active_policy_config())
        return created
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@policy_admin_router.put(
    "/purposes/{purpose_code}",
    response_model=PurposeSummaryResponse,
    summary="Update an existing processing purpose",
)
def update_purpose(
    purpose_code: str,
    req: DynamicPurposeUpdateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> PurposeSummaryResponse:
    """Modify purpose rules, TTL, or activation status."""
    try:
        updated = policy_svc.update_purpose(admin_id=current_user.user_id, purpose_code=purpose_code, req=req)
        if hasattr(request.app.state, "policy_engine"):
            request.app.state.policy_engine.update_config(policy_svc.get_active_policy_config())
        return updated
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@policy_admin_router.delete(
    "/purposes/{purpose_code}",
    response_model=Dict[str, Any],
    summary="Deactivate an existing processing purpose",
)
def delete_purpose(
    purpose_code: str,
    request: Request,
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> Dict[str, Any]:
    """Deactivate purpose safely and log snapshot version."""
    try:
        policy_svc.delete_purpose(admin_id=current_user.user_id, purpose_code=purpose_code)
        if hasattr(request.app.state, "policy_engine"):
            request.app.state.policy_engine.update_config(policy_svc.get_active_policy_config())
        return {"success": True, "purpose_code": purpose_code, "status": "DEACTIVATED"}
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


# --------------------------------------------------------------------------
# Custom Entity Management Endpoints
# --------------------------------------------------------------------------
@policy_admin_router.get(
    "/entities",
    response_model=List[CustomEntityResponse],
    summary="List all custom entity definitions",
)
def list_entities(
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> List[CustomEntityResponse]:
    """Retrieve all custom entity recognizers."""
    return policy_svc.list_custom_entities()


@policy_admin_router.post(
    "/entities",
    response_model=CustomEntityResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new custom entity recognizer",
)
def create_custom_entity(
    req: CustomEntityCreateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> CustomEntityResponse:
    """Create a custom entity with ReDoS validation and immediately bind it to Presidio / GLiNER."""
    try:
        created = policy_svc.create_custom_entity(admin_id=current_user.user_id, req=req)
        # Hot-sync runtime recognizer registry
        presidio = getattr(request.app.state, "presidio_engine", None)
        gliner = getattr(request.app.state, "gliner_engine", None)
        if presidio:
            policy_svc.sync_recognizers_to_engine(presidio, gliner)
        return created
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@policy_admin_router.put(
    "/entities/{entity_type}",
    response_model=CustomEntityResponse,
    summary="Update a custom entity recognizer",
)
def update_custom_entity(
    entity_type: str,
    req: CustomEntityUpdateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> CustomEntityResponse:
    """Update regex, keywords, or active status of a custom entity."""
    try:
        updated = policy_svc.update_custom_entity(admin_id=current_user.user_id, entity_type=entity_type, req=req)
        presidio = getattr(request.app.state, "presidio_engine", None)
        gliner = getattr(request.app.state, "gliner_engine", None)
        if presidio:
            policy_svc.sync_recognizers_to_engine(presidio, gliner)
        return updated
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


# --------------------------------------------------------------------------
# Configuration Version History & Rollback
# --------------------------------------------------------------------------
@policy_admin_router.get(
    "/history",
    response_model=List[PolicyVersionHistoryResponse],
    summary="Get configuration version audit history",
)
def get_version_history(
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> List[PolicyVersionHistoryResponse]:
    """Retrieve immutable chronological log of policy version snapshots."""
    return policy_svc.list_version_history()


@policy_admin_router.post(
    "/rollback",
    response_model=PolicyVersionHistoryResponse,
    summary="Rollback to a previous configuration version",
)
def rollback_configuration(
    request: Request,
    version_id: Optional[str] = None,
    body: Optional[RollbackRequest] = None,
    current_user: UserRecord = Depends(require_admin),
    policy_svc: PolicyService = Depends(get_policy_service),
) -> PolicyVersionHistoryResponse:
    """Restore previous configuration snapshot without deleting audit history."""
    target_id = version_id
    if not target_id and body is not None:
        target_id = body.target_version_id or body.version_id
    if not target_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="version_id is required for rollback.")
    try:
        new_v = policy_svc.rollback_to_version(admin_id=current_user.user_id, target_version_id=target_id)
        if hasattr(request.app.state, "policy_engine"):
            request.app.state.policy_engine.update_config(policy_svc.get_active_policy_config())
        return new_v
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
