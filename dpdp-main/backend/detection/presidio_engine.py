"""Local Microsoft Presidio detection engine for Indian and standard PII."""

import logging
from typing import Dict, List, Optional

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    EmailRecognizer,
    IbanRecognizer,
    IpRecognizer,
    PhoneRecognizer,
    UrlRecognizer,
)
import spacy

from config import settings
from detection.custom_recognizers import get_india_recognizers
from detection.entity_mapper import get_entity_priority, normalize_entity_type
from schemas.detection_schema import DetectedEntity
from utils.validators import (
    validate_aadhaar_structure,
    validate_gstin_structure,
    validate_pan_structure,
    validate_passport_structure,
    validate_voter_id_structure,
)

logger = logging.getLogger("privacy_gateway.engine")

_VALIDATOR_BY_ENTITY = {
    "AADHAAR": validate_aadhaar_structure,
    "PAN": validate_pan_structure,
    "GSTIN": validate_gstin_structure,
    "VOTER_ID": validate_voter_id_structure,
    "PASSPORT": validate_passport_structure,
}


class PresidioDetectionEngine:
    """Wraps Presidio AnalyzerEngine with local spaCy NLP and India-specific recognizers."""

    def __init__(
        self,
        spacy_model: str = settings.spacy_model,
        min_confidence_score: float = settings.min_confidence_score,
        voter_id_patterns: Optional[List[str]] = None,
    ) -> None:
        self.spacy_model = spacy_model
        self.min_confidence_score = min_confidence_score
        self.voter_id_patterns = voter_id_patterns or settings.voter_id_patterns

        self.nlp_engine_loaded = False
        self.presidio_initialized = False
        self.recognizers_registered = False
        self.registered_entities: List[str] = []
        self.registered_indian_recognizers: List[str] = []

        self.analyzer = self._initialize_analyzer()

    def _verify_spacy_model(self) -> None:
        """Fail clearly if the configured local spaCy model is not installed."""
        if not spacy.util.is_package(self.spacy_model):
            raise RuntimeError(
                f"Required spaCy model '{self.spacy_model}' is not installed. "
                f"Install it with: python -m spacy download {self.spacy_model}"
            )

    def _initialize_analyzer(self) -> AnalyzerEngine:
        """Initialize local spaCy NLP engine, registry, and Presidio AnalyzerEngine."""
        self._verify_spacy_model()

        nlp_configuration = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": self.spacy_model}],
        }
        provider = NlpEngineProvider(nlp_configuration=nlp_configuration)
        nlp_engine = provider.create_engine()
        self.nlp_engine_loaded = True

        registry = RecognizerRegistry(supported_languages=["en"])

        # Standard PII recognizers (explicitly selected to avoid noisy US-only conflicts)
        standard_recognizers = [
            EmailRecognizer(supported_language="en"),
            PhoneRecognizer(supported_language="en", supported_regions=("IN", "US", "GB")),
            CreditCardRecognizer(supported_language="en"),
            IpRecognizer(supported_language="en"),
            UrlRecognizer(supported_language="en"),
            IbanRecognizer(supported_language="en"),
        ]
        for recognizer in standard_recognizers:
            registry.add_recognizer(recognizer)

        # India-specific custom recognizers
        india_recognizers = get_india_recognizers(voter_id_patterns=self.voter_id_patterns)
        for recognizer in india_recognizers:
            registry.add_recognizer(recognizer)
        self.registered_indian_recognizers = [rec.name for rec in india_recognizers]

        self.recognizers_registered = True

        canonical_entities = sorted(
            {
                normalize_entity_type(entity)
                for recognizer in registry.recognizers
                for entity in recognizer.supported_entities
            }
        )
        self.registered_entities = canonical_entities

        analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            registry=registry,
            supported_languages=["en"],
        )
        self.presidio_initialized = True
        logger.info(
            "PresidioDetectionEngine initialized | model=%s | entities=%s",
            self.spacy_model,
            ",".join(self.registered_entities),
        )
        return analyzer

    def get_status(self) -> Dict[str, object]:
        """Return initialization and readiness status for health checks."""
        return {
            "presidio_initialized": self.presidio_initialized,
            "nlp_engine_status": "loaded" if self.nlp_engine_loaded else "unavailable",
            "nlp_model": self.spacy_model,
            "recognizer_registration_status": (
                "registered" if self.recognizers_registered else "unregistered"
            ),
            "registered_entities": self.registered_entities,
            "registered_indian_recognizers": self.registered_indian_recognizers,
        }

    def _resolve_overlaps(
        self,
        candidates: List[DetectedEntity],
    ) -> List[DetectedEntity]:
        """Remove duplicate or overlapping detections, keeping the strongest non-overlapping spans."""
        ranked = sorted(
            candidates,
            key=lambda item: (
                -round(item.confidence, 4),
                -(item.end - item.start),
                -get_entity_priority(item.entity_type),
                item.start,
            ),
        )

        selected: List[DetectedEntity] = []
        for candidate in ranked:
            overlaps = any(
                candidate.start < existing.end and existing.start < candidate.end
                for existing in selected
            )
            if not overlaps:
                selected.append(candidate)

        selected.sort(key=lambda item: (item.start, item.end))
        return selected

    def _build_detected_entity(self, raw_result: RecognizerResult, original_text: str) -> DetectedEntity:
        """Convert a Presidio RecognizerResult into a normalized DetectedEntity."""
        entity_type = normalize_entity_type(raw_result.entity_type)
        matched_text = original_text[raw_result.start : raw_result.end]
        confidence = round(float(raw_result.score), 4)

        validation_note: Optional[str] = None
        validator = _VALIDATOR_BY_ENTITY.get(entity_type)
        if validator is not None:
            validation_note = validator(matched_text).note

        return DetectedEntity(
            entity_type=entity_type,
            text=matched_text,
            value=matched_text,
            start=raw_result.start,
            end=raw_result.end,
            confidence=confidence,
            source="Presidio",
            validation_note=validation_note,
        )

    def detect(self, text: str) -> List[DetectedEntity]:
        """Run local PII detection on text without modifying input or logging raw PII."""
        if not text or not text.strip():
            raise ValueError("Input text must not be empty.")

        raw_results = self.analyzer.analyze(
            text=text,
            language="en",
            score_threshold=self.min_confidence_score,
        )

        candidates = [self._build_detected_entity(res, text) for res in raw_results]
        resolved = self._resolve_overlaps(candidates)

        logger.info(
            "Detection completed | input_length=%d | entities_detected=%d",
            len(text),
            len(resolved),
        )
        return resolved
