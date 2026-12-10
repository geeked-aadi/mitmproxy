"""Document processing, privacy segregation, multi-layer leakage reduction, and trust scoring (M11)."""

from datetime import datetime, timezone
import json
import logging
import math
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

from fastapi import HTTPException, status
from pydantic import ValidationError

from audit.audit_service import AuditService
from auth.access_service import AccessControlService
from detection.entity_merger import EntityMerger
from detection.gliner_engine import GLiNERDetectionEngine
from detection.presidio_engine import PresidioDetectionEngine
from documents.business_recognizers import BusinessFieldRecognizer
from documents.document_service import DocumentService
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
from llm.provider_factory import create_llm_provider
from policy.policy_engine import PolicyEngine
from schemas.analysis_schema import (
    BusinessInformation,
    DiagnosticFailureInfo,
    DocumentAnalysisResponse,
    DocumentReviewRequest,
    DocumentReviewResponse,
    PageAnalysisItem,
    RiskIndicator,
    StructuredDocumentAnalysis,
    TokenRestorationResponse,
    TrustScoreBreakdown,
    TrustScoreResponse,
)
from schemas.detection_schema import DetectedEntity
from tokenization.mapping_manager import MappingManager
from tokenization.reinsertion import PlaceholderReinserter
from tokenization.tokenizer import LeakageValidationError, PIITokenizer

logger = logging.getLogger("privacy_gateway.documents.processing")


class DocumentProcessingService:
    """Orchestrates secure end-to-end processing of uploaded documents for enterprise LLMs."""

    def __init__(
        self,
        doc_service: DocumentService,
        policy_engine: PolicyEngine,
        access_service: AccessControlService,
        mapping_manager: MappingManager,
        audit_service: AuditService,
        presidio_engine: PresidioDetectionEngine,
        gliner_engine: Optional[GLiNERDetectionEngine],
        entity_merger: EntityMerger,
    ):
        self.doc_service = doc_service
        self.policy_engine = policy_engine
        self.access_service = access_service
        self.mapping_manager = mapping_manager
        self.audit_service = audit_service
        self.presidio_engine = presidio_engine
        self.gliner_engine = gliner_engine
        self.entity_merger = entity_merger
        self.business_recognizer = BusinessFieldRecognizer()
        self.tokenizer = PIITokenizer()
        self.reinserter = PlaceholderReinserter()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.doc_service.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(document_analyses);").fetchall()}
            if cols:
                if "diagnostic_json" not in cols:
                    conn.execute("ALTER TABLE document_analyses ADD COLUMN diagnostic_json TEXT DEFAULT NULL;")
                if "policy_version_id" not in cols:
                    conn.execute("ALTER TABLE document_analyses ADD COLUMN policy_version_id TEXT DEFAULT NULL;")
                if "policy_version_tag" not in cols:
                    conn.execute("ALTER TABLE document_analyses ADD COLUMN policy_version_tag TEXT DEFAULT NULL;")
                if "page_analyses_json" not in cols:
                    conn.execute("ALTER TABLE document_analyses ADD COLUMN page_analyses_json TEXT DEFAULT NULL;")
                if "encrypted_mapping" not in cols:
                    conn.execute("ALTER TABLE document_analyses ADD COLUMN encrypted_mapping TEXT DEFAULT NULL;")
        except Exception:
            pass
        return conn

    # --------------------------------------------------------------------------
    # Multi-Layer Leakage Validation
    # --------------------------------------------------------------------------
    @staticmethod
    def _validate_outbound_leakage(
        sanitized_text: str,
        protected_values: List[str],
    ) -> None:
        """Scan outbound prompt against all known vaulted original sensitive values."""
        for val in protected_values:
            clean_val = val.strip()
            if not clean_val or len(clean_val) < 2:
                continue

            # 1. Word-boundary regex
            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(clean_val)}(?![A-Za-z0-9_])", re.IGNORECASE)
            if pattern.search(sanitized_text):
                logger.error("Outbound leakage validation detected protected PII value in sanitized text")
                raise ValueError("Outbound leakage validation detected unmasked sensitive entity.")

            # 2. Stripped alphanumeric match for IDs (e.g. Aadhaar/PAN formatted vs raw)
            alphanumeric = re.sub(r"[\s\-_]", "", clean_val)
            if len(alphanumeric) >= 8:
                stripped_sanitized = re.sub(r"[\s\-_]", "", sanitized_text)
                if alphanumeric.lower() in stripped_sanitized.lower():
                    # Ensure it is not matching part of a placeholder name
                    if f"<{clean_val}>" not in sanitized_text:
                        logger.error("Outbound leakage validation detected normalized alphanumeric PII match")
                        raise ValueError("Outbound leakage validation detected normalized sensitive entity.")

    @staticmethod
    def _validate_inbound_leakage(
        raw_response: str,
        protected_values: List[str],
    ) -> None:
        """Scan raw LLM output to ensure it does not reflect or hallucinate vaulted original PII."""
        stopwords = {
            "a", "an", "the", "in", "on", "at", "to", "is", "it", "as", "by", "for", "from",
            "with", "or", "and", "no", "not", "us", "id", "if", "be", "so", "up", "do", "me",
            "my", "we", "he", "all", "any", "are", "but", "can", "had", "has", "her", "him",
            "his", "how", "its", "man", "new", "now", "old", "one", "our", "out", "see", "two",
            "way", "who", "boy", "did", "let", "put", "say", "she", "too", "use"
        }
        for val in protected_values:
            clean_val = val.strip()
            if not clean_val or len(clean_val) < 3 or clean_val.lower() in stopwords:
                continue

            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(clean_val)}(?![A-Za-z0-9_])", re.IGNORECASE)
            if pattern.search(raw_response):
                logger.error("Inbound response leakage validation detected original protected value: %s", clean_val)
                raise ValueError("Inbound LLM response contained sensitive values; output concealed.")

    # --------------------------------------------------------------------------
    # Trust Score Computation
    # --------------------------------------------------------------------------
    @staticmethod
    def _calculate_trust_score(
        entities: List[DetectedEntity],
        policy_blocked: bool,
        leakage_passed: bool,
        schema_valid: bool,
        page_count: int,
        extracted_pages: int,
    ) -> Tuple[float, str, TrustScoreBreakdown, str]:
        """Calculate explainable trust score with explicit zero-entity N/A handling and penalties."""
        # Hard Security Fail-Closed Gates
        if policy_blocked or not leakage_passed or not schema_valid:
            breakdown = TrustScoreBreakdown(
                detection_confidence=None if not entities else round(float(sum(e.confidence for e in entities) / len(entities) * 100.0), 1),
                policy_compliance=0.0 if policy_blocked else 100.0,
                sanitization_integrity=0.0 if not leakage_passed else 100.0,
                leakage_validation=0.0 if not leakage_passed else 100.0,
                schema_validity=0.0 if not schema_valid else 100.0,
                extraction_completeness=100.0 if page_count <= 0 else min(100.0, round((extracted_pages / max(1, page_count)) * 100.0, 1)),
            )
            return (
                0.0,
                "CRITICAL_FAIL",
                breakdown,
                "Trust score forced to 0.0 due to critical security gate failure (Policy, Leakage, or Schema).",
            )

        # Extraction completeness ratio
        s_comp = 100.0 if page_count <= 0 else min(100.0, round((extracted_pages / max(1, page_count)) * 100.0, 1))
        s_pol = 100.0
        s_san = 100.0
        s_leak = 100.0
        s_schema = 100.0

        if len(entities) > 0:
            s_det = round(float(sum(e.confidence for e in entities) / len(entities) * 100.0), 1)
            # Weighted formula: 15% Det, 25% Pol, 20% San, 20% Leak, 10% Schema, 10% Comp
            overall = (
                0.15 * s_det
                + 0.25 * s_pol
                + 0.20 * s_san
                + 0.20 * s_leak
                + 0.10 * s_schema
                + 0.10 * s_comp
            )
            explanation = (
                f"Calculated across 6 gates: Mean detection confidence ({s_det}%), Policy compliance (100%), "
                f"Sanitization integrity (100%), Zero-leakage verification (100%), Schema validity (100%), "
                f"Extraction completeness ({s_comp}%)."
            )
            detection_confidence_val = s_det
        else:
            # Zero entities detected: detection confidence is N/A (None).
            # Weight is redistributed across remaining 5 factors (0.85 sum).
            detection_confidence_val = None
            raw_sum = (
                0.25 * s_pol
                + 0.20 * s_san
                + 0.20 * s_leak
                + 0.10 * s_schema
                + 0.10 * s_comp
            )
            overall = raw_sum / 0.85
            explanation = (
                f"No sensitive entities detected (Detection Confidence: N/A). "
                f"Score computed from compliance, sanitization, leakage, schema, and extraction completeness ({s_comp}%)."
            )

        overall = round(max(0.0, min(100.0, overall)), 1)

        if overall >= 90.0:
            rating = "VERIFIED_TRUST"
        elif overall >= 80.0:
            rating = "HIGH_TRUST"
        elif overall >= 65.0:
            rating = "MEDIUM_TRUST"
        elif overall >= 50.0:
            rating = "LOW_TRUST"
        else:
            rating = "CRITICAL_FAIL"

        breakdown = TrustScoreBreakdown(
            detection_confidence=detection_confidence_val,
            policy_compliance=s_pol,
            sanitization_integrity=s_san,
            leakage_validation=s_leak,
            schema_validity=s_schema,
            extraction_completeness=s_comp,
        )
        return overall, rating, breakdown, explanation

    # --------------------------------------------------------------------------
    # Document Processing Pipeline
    # --------------------------------------------------------------------------
    def process_document_llm(
        self,
        document_id: str,
        enterprise_id: str,
        purpose: str = "GENERAL",
        provider_name: str = "gemini",
        model_name: Optional[str] = None,
    ) -> DocumentAnalysisResponse:
        """Execute intelligent privacy processing, LLM generation, response segregation, and trust scoring."""
        t0 = time.perf_counter()
        analysis_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        selected_provider = provider_name.strip().lower()
        requested_model_name = model_name.strip() if model_name and model_name.strip() else None

        # Step 1: Retrieve and decrypt document text enforcing tenant isolation
        decrypted_text, doc_row = self.doc_service.get_decrypted_document_text(
            document_id=document_id,
            enterprise_id=enterprise_id,
        )

        if doc_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Document '{document_id}' not found.",
            )

        if decrypted_text is None:
            # Legacy document (encrypted_full_text is NULL)
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Document was uploaded prior to full-text encrypted pipeline. Please re-upload this document to enable intelligent LLM processing.",
            )

        # Step 2: Validate enterprise permissions for the purpose
        enterprise_perms = self.access_service.get_active_permissions_map(
            enterprise_id=enterprise_id,
            purpose=purpose,
        )

        # Step 3: Run local detection on full decrypted text
        presidio_entities = self.presidio_engine.detect(decrypted_text) if decrypted_text.strip() else []
        gliner_entities = (
            self.gliner_engine.predict(decrypted_text)
            if (self.gliner_engine and self.gliner_engine.initialized and decrypted_text.strip())
            else []
        )
        tables = []
        try:
            extraction_meta = json.loads(doc_row["extraction_json"]) if doc_row["extraction_json"] else {}
            tables = extraction_meta.get("tables", [])
        except Exception:
            pass

        business_entities = (
            self.business_recognizer.detect(decrypted_text, tables)
            if decrypted_text.strip()
            else []
        )
        merged_entities = self.entity_merger.merge(
            decrypted_text, presidio_entities, gliner_entities + business_entities
        )

        # Step 4: Evaluate privacy policy
        policy_eval = self.policy_engine.evaluate_for_enterprise(
            entities=merged_entities,
            enterprise_permissions=enterprise_perms,
            purpose=purpose,
        )

        request_id = str(uuid.uuid4())

        if policy_eval.blocked:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            is_unapproved = "PURPOSE_ACCESS_UNAPPROVED" in policy_eval.blocked_entity_types
            err_code = "PURPOSE_ACCESS_UNAPPROVED" if is_unapproved else "PRIVACY_POLICY_BLOCKED"
            err_msg = (
                f"Enterprise tenant does not have approved permissions for purpose '{purpose}'."
                if is_unapproved
                else f"Blocked by privacy policy for entity type(s): {', '.join(policy_eval.blocked_entity_types)}."
            )
            rec_action = (
                f"Submit an Access Request for purpose '{purpose}' from the dashboard and obtain Administrator approval."
                if is_unapproved
                else "Ensure document does not contain blocked entity types or request permission changes."
            )
            self._save_failure_record(
                analysis_id=analysis_id,
                document_id=document_id,
                enterprise_id=enterprise_id,
                request_id=request_id,
                provider=selected_provider,
                model="NOT_SELECTED",
                purpose=purpose,
                status_code="POLICY_BLOCKED",
                error_type="PolicyViolationError",
                error_msg=err_msg,
                sanitized_prompt="[BLOCKED_BY_POLICY]",
                created_at=created_at,
                error_code=err_code,
                stage="POLICY_EVALUATION",
                recommended_action=rec_action,
                policy_version_tag=policy_eval.policy_version,
            )
            # Log to SQLite audit DB
            self.audit_service.save_blocked_request(
                request_id=request_id,
                provider=selected_provider,
                model="NOT_SELECTED",
                policy_version=policy_eval.policy_version,
                policy_purpose=purpose,
                policy_decision=policy_eval.policy_decision,
                policy_actions=policy_eval.policy_actions,
                processing_latency_ms=elapsed_ms,
                enterprise_id=enterprise_id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"[{err_code}] {err_msg} Recommended action: {rec_action}",
            )

        # Step 5: Tokenize & Mask
        try:
            token_result = self.tokenizer.tokenize(
                decrypted_text,
                merged_entities,
                entity_actions=policy_eval.entity_action_by_index,
            )
        except LeakageValidationError as exc:
            err_code = "TOKENIZATION_LEAKAGE_DETECTED"
            rec_action = "Document contains sensitive data that could not be fully sanitized. Halting processing to protect data privacy."
            self._save_failure_record(
                analysis_id=analysis_id,
                document_id=document_id,
                enterprise_id=enterprise_id,
                request_id=request_id,
                provider=selected_provider,
                model="NOT_SELECTED",
                purpose=purpose,
                status_code="FAILED_SECURITY_VALIDATION",
                error_type="LeakageValidationError",
                error_msg=str(exc),
                sanitized_prompt="[LEAKAGE_DETECTED_WITHHELD]",
                created_at=created_at,
                error_code=err_code,
                stage="TOKENIZATION",
                recommended_action=rec_action,
                policy_version_tag=policy_eval.policy_version,
            )
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"[{err_code}] Tokenization leakage validation detected unmasked sensitive entity. Recommended action: {rec_action}",
            ) from exc

        # Store encrypted mapping in ephemeral token vault with TTL
        self.mapping_manager.store_mapping(
            request_id=request_id,
            mapping=token_result.placeholder_to_original,
            ttl_seconds=policy_eval.mapping_ttl_seconds,
            enterprise_id=enterprise_id,
        )

        # Step 6: Multi-layer outbound leakage validation
        protected_original_values = list(token_result.placeholder_to_original.values())
        try:
            self._validate_outbound_leakage(
                sanitized_text=token_result.sanitized_text,
                protected_values=protected_original_values,
            )
        except ValueError as exc:
            err_code = "OUTBOUND_LEAKAGE_BLOCKED"
            rec_action = "Document contains unmasked sensitive data. Halting processing to protect data privacy."
            self._save_failure_record(
                analysis_id=analysis_id,
                document_id=document_id,
                enterprise_id=enterprise_id,
                request_id=request_id,
                provider=selected_provider,
                model="NOT_SELECTED",
                purpose=purpose,
                status_code="FAILED_SECURITY_VALIDATION",
                error_type="OutboundLeakageError",
                error_msg="Outbound leakage validation detected unmasked sensitive entity.",
                sanitized_prompt="[LEAKAGE_DETECTED_WITHHELD]",
                created_at=created_at,
                error_code=err_code,
                stage="OUTBOUND_LEAKAGE_SCAN",
                recommended_action=rec_action,
                policy_version_tag=policy_eval.policy_version,
            )
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"[{err_code}] Outbound security validation detected unmasked sensitive entity; provider was not called. Recommended action: {rec_action}",
            ) from exc

        # Step 7: Construct analytical prompt enforcing JSON segregation
        prompt = self._build_prompt(token_result.sanitized_text, purpose)

        # Step 8: Explicit LLM provider execution
        try:
            client = create_llm_provider(selected_provider, model_name=requested_model_name)
            raw_llm_response = client.generate_content(prompt)
            model_name = client.model_name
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
            if isinstance(exc, LLMConfigurationError):
                err_code = "LLM_UNCONFIGURED"
                stage = "LLM_CONFIGURATION"
                rec = "Configure GEMINI_API_KEY in the runtime environment or select local Ollama provider."
                http_status = status.HTTP_503_SERVICE_UNAVAILABLE
            elif isinstance(exc, LLMServiceUnavailableError):
                err_code = "LLM_SERVICE_UNAVAILABLE"
                stage = "LLM_CONNECTION"
                rec = "Ensure local Ollama service is running on http://127.0.0.1:11434 or select Gemini provider."
                http_status = status.HTTP_503_SERVICE_UNAVAILABLE
            elif isinstance(exc, LLMModelUnavailableError):
                err_code = "LLM_MODEL_UNAVAILABLE"
                stage = "LLM_CONFIGURATION"
                rec = f"The requested model is not installed. Run 'ollama pull {requested_model_name or 'model'}' or select an installed model."
                http_status = status.HTTP_404_NOT_FOUND
            elif isinstance(exc, LLMRateLimitError):
                err_code = "LLM_RATE_LIMIT"
                stage = "LLM_EXECUTION"
                rec = "Wait for provider rate limits to reset before retrying."
                http_status = status.HTTP_429_TOO_MANY_REQUESTS
            elif isinstance(exc, LLMTimeoutError):
                err_code = "LLM_TIMEOUT"
                stage = "LLM_EXECUTION"
                rec = "The provider took too long to respond. Retry with shorter content or check latency."
                http_status = status.HTTP_504_GATEWAY_TIMEOUT
            elif isinstance(exc, LLMEmptyResponseError):
                err_code = "LLM_EMPTY_RESPONSE"
                stage = "LLM_EXECUTION"
                rec = "The provider returned an empty response. Verify model availability and prompt parameters."
                http_status = status.HTTP_502_BAD_GATEWAY
            else:
                err_code = "LLM_PROVIDER_ERROR"
                stage = "LLM_EXECUTION"
                rec = "External provider returned an error. Review provider configuration."
                http_status = status.HTTP_502_BAD_GATEWAY

            self._save_failure_record(
                analysis_id=analysis_id,
                document_id=document_id,
                enterprise_id=enterprise_id,
                request_id=request_id,
                provider=selected_provider,
                model=getattr(locals().get("client", None), "model_name", "UNKNOWN"),
                purpose=purpose,
                status_code="FAILED",
                error_type=type(exc).__name__,
                error_msg=str(exc),
                sanitized_prompt=token_result.sanitized_text,
                created_at=created_at,
                error_code=err_code,
                stage=stage,
                recommended_action=rec,
                policy_version_tag=policy_eval.policy_version,
            )
            raise HTTPException(
                status_code=http_status,
                detail=f"[{err_code}] {str(exc)} Recommended action: {rec}",
            ) from exc
        except Exception as exc:
            err_code = "INTERNAL_PROCESSING_ERROR"
            stage = "LLM_EXECUTION"
            rec = "An unexpected error occurred during execution. Contact platform administrator."
            self._save_failure_record(
                analysis_id=analysis_id,
                document_id=document_id,
                enterprise_id=enterprise_id,
                request_id=request_id,
                provider=selected_provider,
                model="UNKNOWN",
                purpose=purpose,
                status_code="FAILED",
                error_type=type(exc).__name__,
                error_msg=str(exc),
                sanitized_prompt=token_result.sanitized_text,
                created_at=created_at,
                error_code=err_code,
                stage=stage,
                recommended_action=rec,
                policy_version_tag=policy_eval.policy_version,
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"[{err_code}] Unexpected error during LLM generation. Recommended action: {rec}",
            ) from exc

        # Step 9: Inbound LLM leakage validation
        try:
            self._validate_inbound_leakage(
                raw_response=raw_llm_response,
                protected_values=protected_original_values,
            )
        except ValueError as exc:
            err_code = "INBOUND_LEAKAGE_DETECTED"
            stage = "INBOUND_LEAKAGE_SCAN"
            rec = "LLM output attempted to echo sensitive identity values. Output suppressed."
            self._save_failure_record(
                analysis_id=analysis_id,
                document_id=document_id,
                enterprise_id=enterprise_id,
                request_id=request_id,
                provider=selected_provider,
                model=model_name,
                purpose=purpose,
                status_code="FAILED_SECURITY_VALIDATION",
                error_type="InboundLeakageError",
                error_msg="LLM output contained sensitive values; output suppressed.",
                sanitized_prompt=token_result.sanitized_text,
                created_at=created_at,
                error_code=err_code,
                stage=stage,
                recommended_action=rec,
                policy_version_tag=policy_eval.policy_version,
            )
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"[{err_code}] LLM output contained sensitive values; output was suppressed for security. Recommended action: {rec}",
            ) from exc

        # Step 10: Strict Pydantic JSON response validation
        structured_analysis = self._parse_and_validate_response(
            raw_response=raw_llm_response,
            client=client,
            prompt=prompt,
        )

        if structured_analysis is None:
            err_code = "RESPONSE_SCHEMA_INVALID"
            stage = "SCHEMA_VALIDATION"
            rec = "LLM output failed to conform to the required structured analytical format. Consider using a higher capability model."
            self._save_failure_record(
                analysis_id=analysis_id,
                document_id=document_id,
                enterprise_id=enterprise_id,
                request_id=request_id,
                provider=selected_provider,
                model=model_name,
                purpose=purpose,
                status_code="FAILED_SCHEMA_VALIDATION",
                error_type="SchemaValidationError",
                error_msg="LLM response failed structured JSON validation after repair attempt.",
                sanitized_prompt=token_result.sanitized_text,
                created_at=created_at,
                error_code=err_code,
                stage=stage,
                recommended_action=rec,
                policy_version_tag=policy_eval.policy_version,
            )
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"[{err_code}] LLM response failed structured schema validation. Recommended action: {rec}",
            )

        # Step 11: Compute Explainable Trust Score
        page_count = doc_row["total_pages"] if doc_row["total_pages"] else 1
        extracted_pages = page_count  # In M10, all detected pages are extracted
        overall_score, rating, breakdown, explanation = self._calculate_trust_score(
            entities=merged_entities,
            policy_blocked=False,
            leakage_passed=True,
            schema_valid=True,
            page_count=page_count,
            extracted_pages=extracted_pages,
        )

        trust_response = TrustScoreResponse(
            overall_score=overall_score,
            rating=rating,
            breakdown=breakdown,
            explanation=explanation,
        )

        # Step 12: Build page-wise analysis breakdown
        page_analyses = self._build_page_analyses(
            raw_text=decrypted_text,
            sanitized_text=token_result.sanitized_text,
            file_format=doc_row["file_format"] if doc_row["file_format"] else "TXT",
            entities=merged_entities,
            applied_actions=policy_eval.policy_actions,
            token_mappings={orig: tok for tok, orig in token_result.placeholder_to_original.items()},
            structured_analysis=structured_analysis,
        )
        page_analyses_json = json.dumps([p.model_dump() for p in page_analyses]) if page_analyses else None

        # Encrypt placeholder-to-original mapping for authorized post-approval restoration
        enc_mapping_str: Optional[str] = None
        if token_result.placeholder_to_original:
            try:
                enc_bytes = self.mapping_manager._encryptor.encrypt_mapping(
                    token_result.placeholder_to_original
                )
                enc_mapping_str = enc_bytes.decode("utf-8")
            except Exception as exc:
                logger.warning("Failed to encrypt token mapping for analysis record: %s", exc)

        # Step 13: Persist success record to database
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO document_analyses (
                    analysis_id, document_id, enterprise_id, request_id, provider,
                    model, purpose, status, analysis_json, trust_score,
                    trust_breakdown_json, sanitized_prompt, review_status,
                    reviewer_notes, reviewed_at, created_at, policy_version_tag, page_analyses_json,
                    encrypted_mapping
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?, ?, ?, 'PENDING', NULL, NULL, ?, ?, ?, ?);
                """,
                (
                    analysis_id,
                    document_id,
                    enterprise_id,
                    request_id,
                    selected_provider,
                    model_name,
                    purpose,
                    structured_analysis.model_dump_json(),
                    overall_score,
                    trust_response.model_dump_json(),
                    token_result.sanitized_text,
                    created_at,
                    policy_eval.policy_version,
                    page_analyses_json,
                    enc_mapping_str,
                ),
            )

        logger.info(
            "Document analysis completed | analysis_id=%s | doc_id=%s | provider=%s | score=%.1f",
            analysis_id,
            document_id,
            selected_provider,
            overall_score,
        )

        return DocumentAnalysisResponse(
            success=True,
            analysis_id=analysis_id,
            document_id=document_id,
            status="COMPLETED",
            provider=selected_provider,
            model=model_name,
            purpose=purpose,
            policy_version_tag=policy_eval.policy_version,
            applied_actions=policy_eval.policy_actions,
            sanitized_prompt_preview=token_result.sanitized_text[:1500],
            analysis=structured_analysis,
            page_analyses=page_analyses,
            trust_score=trust_response,
            diagnostic=None,
            review_status="PENDING",
            created_at=created_at,
        )

    # --------------------------------------------------------------------------
    # Retrieval & Enterprise Review
    # --------------------------------------------------------------------------
    def get_document_analysis(
        self, document_id: str, enterprise_id: str
    ) -> Optional[DocumentAnalysisResponse]:
        """Retrieve latest analysis for a document enforcing tenant isolation."""
        with self._get_connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM document_analyses
                WHERE document_id = ? AND enterprise_id = ?
                ORDER BY created_at DESC LIMIT 1;
                """,
                (document_id, enterprise_id),
            ).fetchone()

            if not row:
                return None

            analysis_obj = None
            if row["analysis_json"] and row["analysis_json"] != "{}":
                try:
                    analysis_obj = StructuredDocumentAnalysis.model_validate_json(row["analysis_json"])
                except Exception:
                    pass

            trust_obj = None
            if row["trust_breakdown_json"] and row["trust_breakdown_json"] != "{}":
                try:
                    trust_obj = TrustScoreResponse.model_validate_json(row["trust_breakdown_json"])
                except Exception:
                    pass

            diag_obj = None
            row_keys = row.keys()
            if "diagnostic_json" in row_keys and row["diagnostic_json"]:
                try:
                    diag_obj = DiagnosticFailureInfo.model_validate_json(row["diagnostic_json"])
                except Exception:
                    pass
            elif row["status"] != "COMPLETED":
                diag_obj = DiagnosticFailureInfo(
                    error_code="PROCESSING_FAILED",
                    stage="EXECUTION",
                    message=row["reviewer_notes"] or f"Processing failed with status: {row['status']}",
                    recommended_action="Review document and configuration before retrying.",
                    timestamp=row["created_at"],
                )

            page_analyses_obj = None
            if "page_analyses_json" in row_keys and row["page_analyses_json"]:
                try:
                    raw_list = json.loads(row["page_analyses_json"])
                    page_analyses_obj = [PageAnalysisItem.model_validate(p) for p in raw_list]
                except Exception:
                    pass

            return DocumentAnalysisResponse(
                success=True,
                analysis_id=row["analysis_id"],
                document_id=row["document_id"],
                status=row["status"],
                provider=row["provider"],
                model=row["model"],
                purpose=row["purpose"],
                policy_version_id=row["policy_version_id"] if "policy_version_id" in row_keys else None,
                policy_version_tag=row["policy_version_tag"] if "policy_version_tag" in row_keys else None,
                applied_actions={},
                sanitized_prompt_preview=row["sanitized_prompt"][:1500] if row["sanitized_prompt"] else "",
                analysis=analysis_obj,
                page_analyses=page_analyses_obj,
                trust_score=trust_obj,
                diagnostic=diag_obj,
                review_status=row["review_status"],
                reviewer_notes=row["reviewer_notes"],
                reviewed_at=row["reviewed_at"],
                created_at=row["created_at"],
            )

    def review_analysis(
        self,
        document_id: str,
        enterprise_id: str,
        review_data: DocumentReviewRequest,
    ) -> DocumentReviewResponse:
        """Submit enterprise review and acknowledgment enforcing tenant isolation."""
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            row = conn.execute(
                """
                SELECT analysis_id FROM document_analyses
                WHERE document_id = ? AND enterprise_id = ?
                ORDER BY created_at DESC LIMIT 1;
                """,
                (document_id, enterprise_id),
            ).fetchone()

            if not row:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"No analysis record found for document '{document_id}'.",
                )

            analysis_id = row["analysis_id"]
            conn.execute(
                """
                UPDATE document_analyses
                SET review_status = ?, reviewer_notes = ?, reviewed_at = ?
                WHERE analysis_id = ?;
                """,
                (review_data.review_status, review_data.reviewer_notes, now, analysis_id),
            )

        logger.info(
            "Document analysis reviewed | analysis_id=%s | status=%s | reviewer=%s",
            analysis_id,
            review_data.review_status,
            enterprise_id,
        )

        return DocumentReviewResponse(
            success=True,
            document_id=document_id,
            analysis_id=analysis_id,
            review_status=review_data.review_status,
            reviewed_by=enterprise_id,
            reviewed_at=now,
            reviewer_notes=review_data.reviewer_notes,
        )

    # --------------------------------------------------------------------------
    # Token Restoration Lifecycle
    # --------------------------------------------------------------------------
    def restore_tokens_for_review(
        self,
        document_id: str,
        analysis_id: str,
        enterprise_id: str,
    ) -> TokenRestorationResponse:
        """Locally restore <TOKEN> placeholders strictly for authorized review (MASKED values remain masked)."""
        with self._get_connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM document_analyses
                WHERE analysis_id = ? AND document_id = ? AND enterprise_id = ?;
                """,
                (analysis_id, document_id, enterprise_id),
            ).fetchone()

            if not row:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Analysis record not found or belongs to another tenant.",
                )

            request_id = row["request_id"]
            analysis_data = json.loads(row["analysis_json"]) if row["analysis_json"] else {}

        # Retrieve request-scoped mapping from ephemeral encrypted vault enforcing 900s TTL
        try:
            mapping = self.mapping_manager.retrieve_mapping(request_id, enterprise_id=enterprise_id)
        except KeyError:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Token mapping for this analysis has expired (900s TTL elapsed) or is unavailable due to an application restart. Token restoration is strictly an ephemeral review capability and original values can no longer be restored.",
            )
        except PermissionError:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Analysis record not found or belongs to another tenant.",
            )

        # Restore summary and observations locally (single-pass, never restoring [MASKED_*])
        summary_text = analysis_data.get("analysis_summary", "")
        reinsert_summary = self.reinserter.reinsert_from_mapping(summary_text, mapping)

        restored_observations = []
        for obs in analysis_data.get("financial_observations", []):
            res_obs = self.reinserter.reinsert_from_mapping(obs, mapping)
            restored_observations.append(res_obs.restored_text)

        logger.info(
            "Local token restoration executed | analysis_id=%s | restored_count=%d",
            analysis_id,
            reinsert_summary.restored_count,
        )

        return TokenRestorationResponse(
            success=True,
            analysis_id=analysis_id,
            document_id=document_id,
            restored_count=reinsert_summary.restored_count,
            restored_summary=reinsert_summary.restored_text,
            restored_observations=restored_observations,
            reinsertion_status=reinsert_summary.reinsertion_status,
        )

    def get_authorized_token_mapping(
        self,
        document_id: str,
        enterprise_id: str,
        analysis_id: Optional[str] = None,
    ) -> Dict[str, str]:
        """Locally retrieve and decrypt authorized TOKENIZE mappings for an approved document analysis enforcing tenant isolation."""
        with self._get_connection() as conn:
            query = """
                SELECT * FROM document_analyses
                WHERE document_id = ? AND enterprise_id = ?
            """
            params: List[Any] = [document_id, enterprise_id]
            if analysis_id:
                query += " AND analysis_id = ?"
                params.append(analysis_id)
            query += " ORDER BY created_at DESC LIMIT 1;"

            row = conn.execute(query, params).fetchone()
            if not row:
                logger.warning(
                    "Token mapping retrieval rejected: no analysis found | doc_id=%s | tenant=%s",
                    document_id,
                    enterprise_id,
                )
                return {}

            # Strict guard: Analysis must be APPROVED
            if row["review_status"] != "APPROVED":
                logger.warning(
                    "Token mapping retrieval blocked: analysis not approved | doc_id=%s | status=%s",
                    document_id,
                    row["review_status"],
                )
                return {}

            request_id = row["request_id"]
            row_keys = row.keys()
            encrypted_mapping_db = row["encrypted_mapping"] if "encrypted_mapping" in row_keys else None

        # 1. Attempt retrieval from ephemeral token vault (InMemoryTokenVault)
        try:
            mapping = self.mapping_manager.retrieve_mapping(request_id, enterprise_id=enterprise_id)
            if mapping:
                logger.info(
                    "Token mapping retrieved from ephemeral vault | doc_id=%s | tokens=%d",
                    document_id,
                    len(mapping),
                )
                return mapping
        except (KeyError, PermissionError):
            pass

        # 2. Attempt retrieval from persisted encrypted_mapping in document_analyses
        if encrypted_mapping_db:
            try:
                mapping = self.mapping_manager._encryptor.decrypt_mapping(encrypted_mapping_db.encode("utf-8"))
                if mapping:
                    logger.info(
                        "Token mapping decrypted from encrypted analysis storage | doc_id=%s | tokens=%d",
                        document_id,
                        len(mapping),
                    )
                    return mapping
            except Exception as exc:
                logger.warning("Failed to decrypt stored mapping: %s", exc)

        # 3. Deterministic reconstruction from encrypted_full_text + entities_json
        try:
            decrypted_text, meta = self.doc_service.get_decrypted_document_text(document_id, enterprise_id)
            if decrypted_text and meta and meta.get("entities_json"):
                raw_entities = json.loads(meta["entities_json"])
                detected_entities = [
                    DetectedEntity(
                        entity_type=e["entity_type"],
                        start=e["start"],
                        end=e["end"],
                        text=decrypted_text[e["start"]:e["end"]],
                        confidence=e.get("confidence", 1.0),
                        source=e.get("source", "RECONSTRUCTED"),
                    )
                    for e in raw_entities
                    if 0 <= e["start"] < e["end"] <= len(decrypted_text)
                ]
                actions = [e.get("policy_action", "TOKENIZE") for e in raw_entities]
                tok_result = self.tokenizer.tokenize(
                    text=decrypted_text,
                    entities=detected_entities,
                    entity_actions=actions,
                )
                if tok_result.placeholder_to_original:
                    try:
                        enc_bytes = self.mapping_manager._encryptor.encrypt_mapping(tok_result.placeholder_to_original)
                        with self._get_connection() as conn:
                            conn.execute(
                                "UPDATE document_analyses SET encrypted_mapping = ? WHERE analysis_id = ? AND enterprise_id = ?;",
                                (enc_bytes.decode("utf-8"), row["analysis_id"], enterprise_id),
                            )
                    except Exception:
                        pass
                    logger.info(
                        "Token mapping reconstructed deterministically from encrypted source | doc_id=%s | tokens=%d",
                        document_id,
                        len(tok_result.placeholder_to_original),
                    )
                    return tok_result.placeholder_to_original
        except Exception as exc:
            logger.warning("Deterministic token mapping reconstruction failed: %s", exc)

        return {}

    # --------------------------------------------------------------------------
    # Helper Utilities
    # --------------------------------------------------------------------------
    def _save_failure_record(
        self,
        analysis_id: str,
        document_id: str,
        enterprise_id: str,
        request_id: str,
        provider: str,
        model: str,
        purpose: str,
        status_code: str,
        error_type: str,
        error_msg: str,
        sanitized_prompt: str,
        created_at: str,
        error_code: str = "PROCESSING_FAILED",
        stage: str = "EXECUTION",
        recommended_action: str = "Check document and configuration before retrying.",
        policy_version_tag: Optional[str] = None,
        policy_version_id: Optional[str] = None,
    ) -> None:
        """Persist structured diagnostic failure record with valid TrustScoreResponse."""
        diag_info = DiagnosticFailureInfo(
            error_code=error_code,
            stage=stage,
            message=error_msg,
            recommended_action=recommended_action,
            timestamp=created_at,
        )
        fail_trust = TrustScoreResponse(
            overall_score=0.0,
            rating="CRITICAL_FAIL",
            breakdown=TrustScoreBreakdown(
                detection_confidence=None,
                policy_compliance=0.0,
                sanitization_integrity=0.0,
                leakage_validation=0.0,
                schema_validity=0.0,
                extraction_completeness=0.0,
            ),
            explanation=f"Processing halted at stage '{stage}': [{error_code}] {error_msg}",
        )
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO document_analyses (
                    analysis_id, document_id, enterprise_id, request_id, provider,
                    model, purpose, status, analysis_json, trust_score,
                    trust_breakdown_json, sanitized_prompt, review_status,
                    reviewer_notes, reviewed_at, created_at, diagnostic_json,
                    policy_version_id, policy_version_tag
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', 0.0, ?, ?, 'REJECTED', ?, NULL, ?, ?, ?, ?);
                """,
                (
                    analysis_id,
                    document_id,
                    enterprise_id,
                    request_id,
                    provider,
                    model,
                    purpose,
                    status_code,
                    fail_trust.model_dump_json(),
                    sanitized_prompt if sanitized_prompt else "[NOT_GENERATED]",
                    f"Processing failed: [{error_code}] {error_msg}",
                    created_at,
                    diag_info.model_dump_json(),
                    policy_version_id,
                    policy_version_tag,
                ),
            )

    @classmethod
    def _build_page_analyses(
        cls,
        raw_text: str,
        sanitized_text: str,
        file_format: str,
        entities: List[DetectedEntity],
        applied_actions: Dict[str, str],
        token_mappings: Dict[str, str],
        structured_analysis: Optional[StructuredDocumentAnalysis] = None,
    ) -> List[PageAnalysisItem]:
        """Construct structured, page-wise breakdown of sanitized content, detected entities, and findings."""
        upper_format = (file_format or "TXT").upper()
        pages: List[Tuple[int, str, int, int]] = []

        if upper_format == "PDF":
            page_regex = re.compile(r"(?:^|\n)--- Page (\d+) ---\n?")
            matches = list(page_regex.finditer(sanitized_text))
            if matches:
                for idx, m in enumerate(matches):
                    page_num = int(m.group(1))
                    start = m.end()
                    end = matches[idx + 1].start() if idx + 1 < len(matches) else len(sanitized_text)
                    page_chunk = sanitized_text[start:end].strip()
                    pages.append((page_num, page_chunk, start, end))

        if not pages:
            lines = sanitized_text.split("\n")
            lines_per_page = 35
            total = max(1, math.ceil(len(lines) / lines_per_page))
            current_offset = 0
            for i in range(total):
                chunk_lines = lines[i * lines_per_page : (i + 1) * lines_per_page]
                chunk_text = "\n".join(chunk_lines).strip()
                chunk_len = len(chunk_text)
                pages.append((i + 1, chunk_text, current_offset, current_offset + chunk_len))
                current_offset += chunk_len + 1

        total_pages = len(pages)
        items: List[PageAnalysisItem] = []

        for page_num, page_chunk, p_start, p_end in pages:
            page_detected: List[Dict[str, Any]] = []
            page_tokenized: List[Dict[str, Any]] = []
            page_masked: List[Dict[str, Any]] = []
            page_permitted: List[Dict[str, Any]] = []
            biz_metrics: Dict[str, Any] = {}
            obs_list: List[str] = []

            for e in entities:
                in_page = False
                if p_start <= e.start < p_end or p_start < e.end <= p_end:
                    in_page = True
                elif e.text and e.text.lower() in raw_text[p_start:p_end].lower():
                    in_page = True

                if in_page:
                    action = applied_actions.get(e.entity_type, "BLOCK")
                    page_detected.append({
                        "entity_type": e.entity_type,
                        "confidence": round(e.confidence, 3),
                        "source": e.source,
                        "action": action,
                    })

                    if action == "TOKENIZE":
                        tok = token_mappings.get(e.text, f"<{e.entity_type}>")
                        page_tokenized.append({
                            "entity_type": e.entity_type,
                            "token": tok,
                            "action": "TOKENIZE",
                        })
                    elif action == "MASK":
                        page_masked.append({
                            "entity_type": e.entity_type,
                            "mask": f"[MASKED_{e.entity_type}]",
                            "action": "MASK",
                        })
                    elif action == "ALLOW":
                        page_permitted.append({
                            "entity_type": e.entity_type,
                            "value": e.text,
                            "action": "ALLOW",
                        })
                        if e.entity_type == "LOAN_AMOUNT":
                            biz_metrics["loan_amount"] = e.text
                        elif e.entity_type == "ANNUAL_INCOME":
                            biz_metrics["annual_income"] = e.text

            if page_tokenized:
                obs_list.append(f"Identified {len(page_tokenized)} protected personal identifier(s) secured via cryptographic tokenization.")
            if page_masked:
                obs_list.append(f"Redacted {len(page_masked)} identity credential(s) via irreversible DPDP masking.")
            if page_permitted:
                obs_list.append(f"Permitted non-PII business metric(s): {', '.join(sorted({p['entity_type'] for p in page_permitted}))}.")
            if not page_detected:
                obs_list.append("Zero personal identity markers detected on this page.")

            page_findings: List[str] = []
            if structured_analysis:
                if structured_analysis.key_findings:
                    for kf in structured_analysis.key_findings:
                        if any(w.lower() in kf.lower() for w in ["applicant", "income", "loan", "verification", "leverage"]):
                            if kf not in page_findings:
                                page_findings.append(kf)
                                if len(page_findings) >= 2:
                                    break
                if not page_findings and structured_analysis.financial_observations:
                    page_findings.extend(structured_analysis.financial_observations[:2])

            items.append(
                PageAnalysisItem(
                    page_number=page_num,
                    total_pages=total_pages,
                    page_title=f"Page {page_num}",
                    extracted_text=page_chunk[:1000],
                    detected_entities=page_detected,
                    tokenized_entities=page_tokenized,
                    masked_entities=page_masked,
                    permitted_values=page_permitted,
                    business_metrics=biz_metrics,
                    important_findings=page_findings,
                    page_observations=obs_list,
                )
            )

        return items

    @staticmethod
    def _build_prompt(sanitized_text: str, purpose: str) -> str:
        """Construct structured analytical prompt with explicit JSON segregation requirements."""
        return (
            f"You are a Senior Financial Risk Analyst and Underwriting Auditor.\n"
            f"Analyze the following sanitized document content for the purpose: {purpose}.\n\n"
            f"SECURITY & FACTUAL ACCURACY DIRECTIVE:\n"
            f"- Protected personal identity entities have been replaced with tokens (e.g. <PERSON_1>, <PAN_1>) "
            f"or irreversibly masked as [MASKED_TYPE].\n"
            f"- Approved non-PII business metrics (e.g. Loan Amount, Annual Income) are provided in clear text.\n"
            f"- NEVER attempt to guess, infer, or reverse-engineer masked or tokenized identities.\n"
            f"- DO NOT invent financial values, customer information, or evidence not present in the document.\n"
            f"- If an item or attribute is not available in the document, use null or explicitly state 'Not available in the document'.\n"
            f"- You MUST respond ONLY with a valid JSON object matching the following structure:\n"
            f"```json\n"
            f"{{\n"
            f'  "analysis_summary": "Executive summary overview of document findings, important business information, and overall assessment.",\n'
            f'  "executive_summary": "Brief executive overview of the document context and findings.",\n'
            f'  "business_information": {{\n'
            f'    "applicant_reference": "<PERSON_1>",\n'
            f'    "loan_amount_requested": 500000.0,\n'
            f'    "annual_income_stated": 80000.0,\n'
            f'    "debt_to_income_ratio": 6.25,\n'
            f'    "employment_details": "Stated occupation or employer, or Not available in the document",\n'
            f'    "relevant_financial_info": "Summary of assets, accounts, or bank statements, or Not available in the document",\n'
            f'    "additional_extracted_attributes": {{}}\n'
            f"  }},\n"
            f'  "financial_observations": [\n'
            f'    "Income assessment: evaluation of documented earnings and solvency.",\n'
            f'    "Loan assessment: evaluation of requested amount relative to capacity.",\n'
            f'    "Financial strengths and weaknesses: key financial observations."\n'
            f"  ],\n"
            f'  "key_findings": [\n'
            f'    "Important observation: key positive or negative finding from document.",\n'
            f'    "Verification required: specific documentation requiring validation."\n'
            f"  ],\n"
            f'  "risk_indicators": [\n'
            f'    {{\n'
            f'      "severity": "HIGH",\n'
            f'      "category": "CREDIT_BURDEN",\n'
            f'      "description": "Applicant requested loan exceeds standard income leverage thresholds."\n'
            f"    }}\n"
            f"  ],\n"
            f'  "recommendations": [\n'
            f'    "Suggested next steps or underwriting actions.",\n'
            f'    "Additional documents required for verification."\n'
            f"  ],\n"
            f'  "processing_status": "COMPLETED"\n'
            f"}}\n"
            f"```\n\n"
            f"DOCUMENT CONTENT:\n"
            f"{sanitized_text}\n"
        )

    def _parse_and_validate_response(
        self,
        raw_response: str,
        client: Any,
        prompt: str,
    ) -> Optional[StructuredDocumentAnalysis]:
        """Strictly parse and validate JSON against Pydantic schema with at most 1 repair attempt."""
        def _extract_json_str(text: str) -> str:
            cleaned = text.strip()
            fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned)
            if fence_match:
                cleaned = fence_match.group(1).strip()
            brace_start = cleaned.find("{")
            brace_end = cleaned.rfind("}")
            if brace_start != -1 and brace_end != -1 and brace_end > brace_start:
                cleaned = cleaned[brace_start : brace_end + 1].strip()
            return cleaned

        clean_text = _extract_json_str(raw_response)

        try:
            parsed = json.loads(clean_text)
            return StructuredDocumentAnalysis.model_validate(parsed)
        except (json.JSONDecodeError, ValidationError) as exc:
            logger.warning("Initial LLM response failed JSON/schema validation: %s. Attempting repair...", exc)

        # Controlled single repair attempt
        repair_prompt = (
            f"Your previous response was not valid JSON matching the required schema.\n"
            f"Previous output was:\n{raw_response[:500]}\n\n"
            f"Please output ONLY the raw valid JSON object adhering strictly to the schema."
        )
        try:
            repaired_text = client.generate_content(repair_prompt).strip()
            repaired_clean = _extract_json_str(repaired_text)
            parsed2 = json.loads(repaired_clean)
            return StructuredDocumentAnalysis.model_validate(parsed2)
        except Exception as repair_exc:
            logger.error("LLM schema repair attempt failed: %s", repair_exc)
            return None
