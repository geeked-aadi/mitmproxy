"""FastAPI entrypoint for MINEARENA PS-02 DPDP-Ready Privacy Gateway (Milestone 2)."""

from contextlib import asynccontextmanager
import hmac
import logging
import os
import time
from typing import Optional
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from audit.audit_repository import AuditDatabaseError, AuditRecord
from audit.audit_service import AuditService
from auth.access_service import AccessControlService
from auth.admin_router import router as admin_router
from auth.auth_router import router as auth_router
from auth.auth_service import AuthService, UserRecord
from auth.dependencies import (
    get_access_service,
    get_current_user,
    require_admin,
    require_approved_user,
    require_enterprise,
    set_access_service,
    set_auth_service,
)
from auth.enterprise_router import router as enterprise_router
from config import configure_logging, settings
from detection.entity_merger import EntityMerger
from detection.gliner_engine import GLiNERDetectionEngine
from detection.presidio_engine import PresidioDetectionEngine
from documents import (
    DocumentProcessingService,
    DocumentService,
    document_router,
    set_document_service,
    set_processing_service,
)
from images import image_router
from llm.exceptions import (
    LLMConfigurationError,
    LLMEmptyResponseError,
    LLMModelUnavailableError,
    LLMNetworkError,
    LLMProviderError,
    LLMRateLimitError,
    LLMServiceUnavailableError,
    LLMTimeoutError,
)
from llm.llm_service import LLMService, OutboundAuditStore
from llm.provider_factory import create_llm_provider
from policy.policy_admin_router import (
    policy_admin_router,
    set_policy_service,
)
from policy.policy_engine import PolicyEngine
from policy.policy_loader import load_policy_config
from policy.policy_service import PolicyService
from schemas.audit_schema import AuditListResponse, AuditRecordResponse
from schemas.detection_schema import (
    DetectRequest,
    DetectResponse,
    HealthResponse,
    RootResponse,
)
from schemas.llm_schema import GenerateRequest, GenerateResponse
from schemas.tokenization_schema import TokenizeRequest, TokenizeResponse
from security.encryption import MappingEncryptor
from security.key_manager import KeyManager
from security.secure_storage import InMemoryTokenVault
from tokenization.mapping_manager import MappingManager
from tokenization.reinsertion import PlaceholderReinserter
from tokenization.tokenizer import LeakageValidationError, PIITokenizer

logger = configure_logging()

_presidio_engine: Optional[PresidioDetectionEngine] = None
_gliner_engine: Optional[GLiNERDetectionEngine] = None
_entity_merger = EntityMerger()
_pii_tokenizer = PIITokenizer()
_placeholder_reinserter = PlaceholderReinserter()
_mapping_manager: Optional[MappingManager] = None
_audit_service: Optional[AuditService] = None
_llm_service: Optional[LLMService] = None
_policy_engine: Optional[PolicyEngine] = None


def get_presidio_engine() -> PresidioDetectionEngine:
    """Return the initialized Presidio detection engine or raise 503 if unavailable."""
    if _presidio_engine is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Presidio detection engine is not initialized.",
        )
    return _presidio_engine


def get_mapping_manager() -> MappingManager:
    """Return the initialized encrypted MappingManager or raise 503 if unavailable."""
    if _mapping_manager is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Secure token vault is not initialized.",
        )
    return _mapping_manager


def get_llm_service() -> LLMService:
    """Return the initialized LLMService or raise 503 if unavailable."""
    if _llm_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="LLM service is not initialized.",
        )
    return _llm_service


def get_audit_service() -> AuditService:
    """Return the initialized SQLite AuditService or raise 503 if unavailable."""
    if _audit_service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Audit service is not initialized.",
        )
    return _audit_service


def get_policy_engine() -> PolicyEngine:
    """Return the initialized PolicyEngine or raise 503 if unavailable."""
    if _policy_engine is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Privacy policy engine is not initialized.",
        )
    return _policy_engine


def _verify_audit_access(
    request: Request,
    x_audit_key: Optional[str] = Header(default=None, alias="X-Audit-Key"),
) -> None:
    """Require X-Audit-Key when AUDIT_API_KEY is configured; otherwise restrict to localhost."""
    expected_key = os.getenv("AUDIT_API_KEY", settings.audit_api_key).strip()
    if expected_key:
        supplied = (x_audit_key or "").strip()
        if not supplied or not hmac.compare_digest(supplied, expected_key):
            logger.warning("Unauthorized audit API access attempt")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-Audit-Key.",
            )
        return

    client_host = request.client.host if request.client else ""
    if client_host not in {"127.0.0.1", "::1", "localhost", "testclient"}:
        logger.warning("Blocked non-localhost audit API access when AUDIT_API_KEY is unset")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Audit API access is restricted to localhost unless AUDIT_API_KEY is configured.",
        )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize local Presidio, GLiNER, encrypted vault, policy engine, SQLite audit DB, and LLM provider."""
    global _presidio_engine, _gliner_engine, _mapping_manager, _audit_service, _llm_service, _policy_engine
    logger.info("Starting %s v%s", settings.app_name, settings.app_version)

    if settings.enable_tokenization:
        fernet_key = KeyManager.load_fernet_key()
        encryptor = MappingEncryptor(fernet_key)
        vault = InMemoryTokenVault(default_ttl_seconds=settings.token_vault_ttl_seconds)
        _mapping_manager = MappingManager(encryptor=encryptor, vault=vault)
        logger.info("Secure token vault initialized | ttl_seconds=%d", settings.token_vault_ttl_seconds)

    _presidio_engine = PresidioDetectionEngine(
        spacy_model=settings.spacy_model,
        min_confidence_score=settings.min_confidence_score,
        voter_id_patterns=settings.voter_id_patterns,
    )

    try:
        _gliner_engine = GLiNERDetectionEngine(
            model_name=settings.gliner_model,
            confidence_threshold=settings.gliner_confidence_threshold,
            labels=settings.gliner_labels,
            local_files_only=settings.gliner_local_files_only,
        )
    except Exception as exc:
        _gliner_engine = None
        logger.error("GLiNER initialization failed at startup: %s", type(exc).__name__)

    policy_service = PolicyService()
    _app.state.policy_service = policy_service
    _app.state.presidio_engine = _presidio_engine
    _app.state.gliner_engine = _gliner_engine
    set_policy_service(policy_service)
    policy_service.sync_recognizers_to_engine(_presidio_engine, _gliner_engine)

    try:
        policy_config = policy_service.get_active_policy_config()
    except Exception:
        policy_config = load_policy_config(os.getenv("POLICY_FILE_PATH", settings.policy_file_path))
    _policy_engine = PolicyEngine(config=policy_config)
    _app.state.policy_engine = _policy_engine

    _audit_service = AuditService(db_path=os.getenv("AUDIT_DB_PATH", settings.audit_db_path))
    logger.info("SQLite AuditService initialized")

    auth_db_path = os.getenv("AUTH_DB_PATH", settings.auth_db_path)
    auth_service = AuthService(db_path=auth_db_path)
    _app.state.auth_service = auth_service
    set_auth_service(auth_service)
    access_service = AccessControlService(db_path=auth_db_path)
    _app.state.access_service = access_service
    set_access_service(access_service)
    logger.info("SQLite AuthService and AccessControlService initialized")

    llm_provider = create_llm_provider()
    _llm_service = LLMService(client=llm_provider, audit_store=_audit_service)
    logger.info(
        "LLM provider initialized | provider=%s | model=%s",
        _llm_service.provider_name,
        _llm_service.model_name,
    )

    doc_service = DocumentService(
        presidio_engine=_presidio_engine,
        gliner_engine=_gliner_engine,
        entity_merger=_entity_merger,
        policy_engine=_policy_engine,
    )
    _app.state.document_service = doc_service
    set_document_service(doc_service)
    logger.info("DocumentService initialized")

    processing_service = DocumentProcessingService(
        doc_service=doc_service,
        policy_engine=_policy_engine,
        access_service=access_service,
        mapping_manager=_mapping_manager,
        audit_service=_audit_service,
        presidio_engine=_presidio_engine,
        gliner_engine=_gliner_engine,
        entity_merger=_entity_merger,
    )
    _app.state.processing_service = processing_service
    set_processing_service(processing_service)
    logger.info("DocumentProcessingService initialized")

    yield
    logger.info("Shutting down %s", settings.app_name)
    _presidio_engine = None
    _gliner_engine = None
    _mapping_manager = None
    _audit_service = None
    _llm_service = None
    _policy_engine = None
    _app.state.auth_service = None
    _app.state.access_service = None
    _app.state.document_service = None
    _app.state.processing_service = None
    _app.state.policy_service = None
    set_auth_service(None)
    set_access_service(None)
    set_document_service(None)
    set_processing_service(None)
    set_policy_service(None)


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="DPDP-Ready Privacy Gateway — Milestone 8: Privacy Policy Engine",
    lifespan=lifespan,
    swagger_ui_parameters={"persistAuthorization": True},
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(enterprise_router)
app.include_router(admin_router)
app.include_router(policy_admin_router)
app.include_router(document_router)
app.include_router(image_router)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """Return clean validation error messages without echoing sensitive input text."""
    sanitized_errors = [
        {
            "field": ".".join(str(part) for part in err.get("loc", [])),
            "message": err.get("msg", "Invalid input"),
            "type": err.get("type", "value_error"),
        }
        for err in exc.errors()
    ]
    has_json_decode_error = any(err.get("type") == "json_invalid" for err in sanitized_errors)
    logger.warning("Request validation failed | error_count=%d", len(sanitized_errors))
    content = {
        "success": False,
        "error": "Validation error",
        "details": sanitized_errors,
    }
    if has_json_decode_error:
        content["hint"] = 'Request body must be valid JSON object: {"text": "..."}'
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=content,
    )


@app.get("/", response_model=RootResponse, tags=["System"])
async def root() -> RootResponse:
    """Return project metadata and API status."""
    return RootResponse(
        project=settings.app_name,
        milestone="Milestone 2: Local NER Engine using GLiNER + Presidio",
        version=settings.app_version,
        status="running",
        docs_url="/docs",
    )


@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health() -> HealthResponse:
    """Return initialization status for FastAPI, Presidio, spaCy, recognizers, and GLiNER."""
    presidio_ok = _presidio_engine is not None and _presidio_engine.presidio_initialized
    gliner_ok = _gliner_engine is not None and _gliner_engine.initialized

    if presidio_ok and gliner_ok:
        overall = "healthy"
    elif presidio_ok or gliner_ok:
        overall = "degraded"
    else:
        overall = "unhealthy"

    if _presidio_engine is not None:
        p_status = _presidio_engine.get_status()
        nlp_status = str(p_status["nlp_engine_status"])
        nlp_model = str(p_status["nlp_model"])
        rec_status = str(p_status["recognizer_registration_status"])
        reg_entities = list(p_status["registered_entities"])
        reg_indian = list(p_status["registered_indian_recognizers"])
    else:
        nlp_status = "unavailable"
        nlp_model = settings.spacy_model
        rec_status = "unregistered"
        reg_entities = []
        reg_indian = []

    return HealthResponse(
        status=overall,
        fastapi_status="running",
        presidio_initialized=presidio_ok,
        nlp_engine_status=nlp_status,
        nlp_model=nlp_model,
        recognizer_registration_status=rec_status,
        registered_entities=reg_entities,
        registered_indian_recognizers=reg_indian,
        gliner_initialized=gliner_ok,
        gliner_status="active" if gliner_ok else "unavailable",
        gliner_model=settings.gliner_model,
        overall_detection_status=overall,
    )


def _evaluate_policy_for_caller(
    policy_engine: PolicyEngine,
    entities,
    purpose: str,
    current_user: UserRecord,
    request: Request,
):
    """Evaluate M8 policy, enforcing tenant-approved permissions when called by an ENTERPRISE on single-string API endpoints."""
    if current_user.role == "ENTERPRISE":
        access_service = get_access_service(request)
        ent_perms = access_service.get_active_permissions_map(
            enterprise_id=current_user.user_id,
            purpose=purpose,
        )
        if not ent_perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Enterprise tenant does not have approved permissions for purpose '{purpose}'.",
            )
        return policy_engine.evaluate_for_enterprise(
            entities=entities,
            enterprise_permissions=ent_perms,
            purpose=purpose,
        )
    return policy_engine.evaluate(entities, purpose=purpose)


@app.post("/api/detect", response_model=DetectResponse, tags=["Detection"])
async def detect_pii(
    payload: DetectRequest,
    _current_user: UserRecord = Depends(require_approved_user),
) -> DetectResponse:
    """Detect Indian/standard PII (Presidio) and PERSON/ADDRESS/LOCATION (GLiNER) locally."""
    presidio_engine = get_presidio_engine()
    gliner_active = _gliner_engine is not None and _gliner_engine.initialized

    try:
        presidio_entities = presidio_engine.detect(payload.text)
        gliner_entities = _gliner_engine.predict(payload.text) if gliner_active else []
        merged_entities = _entity_merger.merge(payload.text, presidio_entities, gliner_entities)

        return DetectResponse(
            success=True,
            total_entities=len(merged_entities),
            entities=merged_entities,
            detection_engines={
                "presidio": "active",
                "gliner": "active" if gliner_active else "unavailable",
            },
        )
    except ValueError as exc:
        logger.warning("Detection rejected invalid input: %s", str(exc))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during PII detection: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error during PII detection.",
        ) from exc


@app.post("/api/tokenize", response_model=TokenizeResponse, tags=["Tokenization"])
async def tokenize_pii(
    payload: TokenizeRequest,
    request: Request,
    current_user: UserRecord = Depends(require_approved_user),
) -> TokenizeResponse:
    """Detect PII locally, evaluate privacy policy, replace with placeholders/masks, and store encrypted mapping."""
    presidio_engine = get_presidio_engine()
    mapping_manager = get_mapping_manager()
    policy_engine = get_policy_engine()
    gliner_active = _gliner_engine is not None and _gliner_engine.initialized
    enterprise_id = current_user.user_id if current_user.role == "ENTERPRISE" else None

    try:
        presidio_entities = presidio_engine.detect(payload.text)
        gliner_entities = _gliner_engine.predict(payload.text) if gliner_active else []
        merged_entities = _entity_merger.merge(payload.text, presidio_entities, gliner_entities)

        policy_eval = _evaluate_policy_for_caller(
            policy_engine=policy_engine,
            entities=merged_entities,
            purpose=payload.purpose,
            current_user=current_user,
            request=request,
        )
        if policy_eval.blocked:
            blocked_str = ", ".join(policy_eval.blocked_entity_types)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Request blocked by privacy policy (version={policy_eval.policy_version}, "
                    f"purpose={policy_eval.policy_purpose}) for entity type(s): {blocked_str}."
                ),
            )

        token_result = _pii_tokenizer.tokenize(
            payload.text,
            merged_entities,
            entity_actions=policy_eval.entity_action_by_index,
        )
        request_id = str(uuid.uuid4())
        mapping_manager.store_mapping(
            request_id,
            token_result.placeholder_to_original,
            ttl_seconds=policy_eval.mapping_ttl_seconds,
            enterprise_id=enterprise_id,
        )

        return TokenizeResponse(
            success=True,
            request_id=request_id,
            sanitized_text=token_result.sanitized_text,
            total_entities=token_result.total_entities,
            entity_counts=token_result.entity_counts,
            tokenization_status="completed",
            policy_version=policy_eval.policy_version,
            policy_purpose=policy_eval.policy_purpose,
            policy_decision=policy_eval.policy_decision,
            policy_actions=policy_eval.policy_actions,
        )
    except HTTPException:
        raise
    except ValueError as exc:
        logger.warning("Tokenization rejected invalid input: %s", str(exc))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except LeakageValidationError as exc:
        logger.error("Tokenization aborted due to leakage validation failure")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Sanitized output failed security leakage validation.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected error during PII tokenization: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error during PII tokenization.",
        ) from exc


@app.post("/api/generate", response_model=GenerateResponse, tags=["Generation"])
async def generate_with_privacy_gateway(
    payload: GenerateRequest,
    request: Request,
    current_user: UserRecord = Depends(require_approved_user),
) -> GenerateResponse:
    """Evaluate policy, sanitize PII locally, forward ONLY sanitized text to LLM, then restore locally."""
    t0 = time.perf_counter()
    presidio_engine = get_presidio_engine()
    mapping_manager = get_mapping_manager()
    llm_service = get_llm_service()
    policy_engine = get_policy_engine()
    gliner_active = _gliner_engine is not None and _gliner_engine.initialized
    enterprise_id = current_user.user_id if current_user.role == "ENTERPRISE" else None

    # Step 1: Local detection + policy evaluation + tokenization + leakage validation
    try:
        presidio_entities = presidio_engine.detect(payload.text)
        gliner_entities = _gliner_engine.predict(payload.text) if gliner_active else []
        merged_entities = _entity_merger.merge(payload.text, presidio_entities, gliner_entities)

        policy_eval = _evaluate_policy_for_caller(
            policy_engine=policy_engine,
            entities=merged_entities,
            purpose=payload.purpose,
            current_user=current_user,
            request=request,
        )
        request_id = str(uuid.uuid4())

        if policy_eval.blocked:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if isinstance(llm_service.audit_store, AuditService):
                llm_service.audit_store.save_blocked_request(
                    request_id=request_id,
                    provider=llm_service.provider_name,
                    model=llm_service.model_name,
                    policy_version=policy_eval.policy_version,
                    policy_purpose=policy_eval.policy_purpose,
                    policy_decision=policy_eval.policy_decision,
                    policy_actions=policy_eval.policy_actions,
                    processing_latency_ms=elapsed_ms,
                    enterprise_id=enterprise_id,
                )
            blocked_str = ", ".join(policy_eval.blocked_entity_types)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Request blocked by privacy policy (version={policy_eval.policy_version}, "
                    f"purpose={policy_eval.policy_purpose}) for entity type(s): {blocked_str}."
                ),
            )

        token_result = _pii_tokenizer.tokenize(
            payload.text,
            merged_entities,
            entity_actions=policy_eval.entity_action_by_index,
        )
        mapping_manager.store_mapping(
            request_id,
            token_result.placeholder_to_original,
            ttl_seconds=policy_eval.mapping_ttl_seconds,
            enterprise_id=enterprise_id,
        )
    except HTTPException:
        raise
    except ValueError as exc:
        logger.warning("Generation rejected invalid input: %s", str(exc))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except LeakageValidationError as exc:
        logger.error("Generation aborted: outbound leakage validation failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Sanitized prompt failed security leakage validation; external LLM was not called.",
        ) from exc
    except AuditDatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist blocked-request audit record.",
        ) from exc
    except Exception as exc:
        logger.exception("Tokenization stage failed before LLM call: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Tokenization failed; external LLM was not called.",
        ) from exc

    privacy_status = (
        "raw_pii_exception_allowed" if policy_eval.raw_pii_allowed_entities else "sanitized"
    )

    # Step 2: Forward ONLY sanitized_text to configured LLM provider
    try:
        llm_response_text, audit_record = llm_service.generate(
            request_id=request_id,
            sanitized_prompt=token_result.sanitized_text,
            tokenization_status="completed",
        )
        if isinstance(llm_service.audit_store, AuditService):
            llm_service.audit_store.update_policy_metadata(
                request_id=request_id,
                policy_version=policy_eval.policy_version,
                policy_purpose=policy_eval.policy_purpose,
                policy_decision=policy_eval.policy_decision,
                policy_actions=policy_eval.policy_actions,
            )
            if enterprise_id is not None:
                llm_service.audit_store.update_enterprise_id(request_id, enterprise_id)
    except AuditDatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist outbound audit record.",
        ) from exc
    except (
        LLMConfigurationError,
        LLMServiceUnavailableError,
        LLMRateLimitError,
        LLMTimeoutError,
        LLMModelUnavailableError,
        LLMNetworkError,
        LLMEmptyResponseError,
        LLMProviderError,
    ) as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if isinstance(llm_service.audit_store, AuditService):
            try:
                llm_service.audit_store.update_policy_metadata(
                    request_id=request_id,
                    policy_version=policy_eval.policy_version,
                    policy_purpose=policy_eval.policy_purpose,
                    policy_decision=policy_eval.policy_decision,
                    policy_actions=policy_eval.policy_actions,
                )
                llm_service.audit_store.update_reinsertion(request_id, "not_applicable", 0, elapsed_ms)
            except AuditDatabaseError:
                pass
        if isinstance(exc, (LLMConfigurationError, LLMServiceUnavailableError)):
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
        if isinstance(exc, LLMRateLimitError):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
        if isinstance(exc, LLMTimeoutError):
            raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=str(exc)) from exc
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected error during LLM generation: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unexpected error during LLM generation.",
        ) from exc

    # Step 3: Restore original PII values locally using request_id-isolated encrypted mapping
    try:
        reinsertion = _placeholder_reinserter.reinsert(
            llm_response=llm_response_text,
            request_id=request_id,
            mapping_manager=mapping_manager,
            enterprise_id=enterprise_id,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if isinstance(llm_service.audit_store, AuditService):
            llm_service.audit_store.update_reinsertion(
                request_id=request_id,
                reinsertion_status=reinsertion.reinsertion_status,
                restored_entity_count=reinsertion.restored_count,
                processing_latency_ms=elapsed_ms,
            )
        return GenerateResponse(
            success=True,
            request_id=request_id,
            provider=audit_record.provider,
            model=audit_record.model,
            sanitized_prompt=audit_record.sanitized_prompt,
            gemini_response=llm_response_text,
            restored_response=reinsertion.restored_text,
            reinsertion_status=reinsertion.reinsertion_status,
            restored_entity_count=reinsertion.restored_count,
            privacy_status=privacy_status,
            llm_status=audit_record.llm_status,
            policy_version=policy_eval.policy_version,
            policy_purpose=policy_eval.policy_purpose,
            policy_decision=policy_eval.policy_decision,
            policy_actions=policy_eval.policy_actions,
        )
    except AuditDatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist audit reinsertion metadata.",
        ) from exc
    except KeyError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if isinstance(llm_service.audit_store, AuditService):
            try:
                llm_service.audit_store.update_reinsertion(request_id, "failed", 0, elapsed_ms)
            except AuditDatabaseError:
                pass
        logger.error("Reinsertion failed: mapping missing or expired | request_id=%s", request_id)
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Encrypted mapping for this request is missing or expired.",
        ) from exc
    except ValueError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if isinstance(llm_service.audit_store, AuditService):
            try:
                llm_service.audit_store.update_reinsertion(request_id, "failed", 0, elapsed_ms)
            except AuditDatabaseError:
                pass
        logger.error("Reinsertion failed: decryption or validation error | request_id=%s", request_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to decrypt or restore request mapping.",
        ) from exc


def _to_audit_response(record: AuditRecord) -> AuditRecordResponse:
    return AuditRecordResponse(
        audit_id=record.audit_id,
        request_id=record.request_id,
        timestamp=record.timestamp,
        provider=record.provider,
        model=record.model,
        sanitized_prompt=record.sanitized_prompt,
        llm_status=record.llm_status,
        reinsertion_status=record.reinsertion_status,
        restored_entity_count=record.restored_entity_count,
        privacy_status=record.privacy_status,
        processing_latency_ms=record.processing_latency_ms,
        policy_version=record.policy_version,
        policy_purpose=record.policy_purpose,
        policy_decision=record.policy_decision,
        policy_actions=record.policy_actions,
        enterprise_id=record.enterprise_id,
    )


@app.get("/api/policies", tags=["Policy"])
async def get_active_policies():
    """Return active versioned privacy policy configuration without exposing secrets."""
    policy_engine = get_policy_engine()
    cfg = policy_engine.config
    return {
        "success": True,
        "policy_version": cfg.policy_version,
        "default_action": cfg.default_action.value,
        "default_ttl_seconds": cfg.default_ttl_seconds,
        "allow_raw_pii_to_llm": policy_engine.allow_raw_pii_to_llm,
        "purposes": {
            (purpose.value if hasattr(purpose, "value") else str(purpose)): {
                "mapping_ttl_seconds": p.mapping_ttl_seconds,
                "rules": {
                    etype: (action.value if hasattr(action, "value") else str(action))
                    for etype, action in p.rules.items()
                },
            }
            for purpose, p in cfg.purposes.items()
        },
    }


@app.get(
    "/api/audit",
    response_model=AuditListResponse,
    tags=["Audit"],
)
async def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200, description="Maximum records to return."),
    offset: int = Query(default=0, ge=0, description="Number of records to skip."),
    current_user: UserRecord = Depends(require_approved_user),
) -> AuditListResponse:
    """Return paginated sanitized audit records (ADMIN sees all; ENTERPRISE sees own tenant only)."""
    scoped_enterprise_id = (
        current_user.user_id if current_user.role == "ENTERPRISE" else None
    )

    audit_service = get_audit_service()
    try:
        records = audit_service.list_logs(
            limit=limit, offset=offset, enterprise_id=scoped_enterprise_id
        )
        total = audit_service.count(enterprise_id=scoped_enterprise_id)
        return AuditListResponse(
            success=True,
            total_records=total,
            limit=limit,
            offset=offset,
            records=[_to_audit_response(r) for r in records],
        )
    except AuditDatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


@app.get(
    "/api/audit/{request_id}",
    response_model=AuditRecordResponse,
    tags=["Audit"],
)
async def get_audit_log_by_request_id(
    request_id: str,
    current_user: UserRecord = Depends(require_approved_user),
) -> AuditRecordResponse:
    """Return a single sanitized audit record by request_id (enforcing tenant isolation)."""
    audit_service = get_audit_service()
    try:
        record = audit_service.get_audit_record(request_id)
    except AuditDatabaseError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Audit record not found.",
        )

    if current_user.role == "ENTERPRISE" and record.enterprise_id != current_user.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-tenant access to another enterprise's audit record is forbidden.",
        )

    return _to_audit_response(record)
