"""Local GLiNER Named Entity Recognition engine for PERSON, ADDRESS, and LOCATION."""

import logging
import re
import time
from typing import Dict, List, Optional, Set, Tuple

from gliner import GLiNER
import torch

from config import settings
from detection.entity_mapper import normalize_entity_type
from schemas.detection_schema import DetectedEntity

logger = logging.getLogger("privacy_gateway.gliner")

_CHUNK_CHAR_LIMIT = 1200
_CHUNK_OVERLAP_CHARS = 150

# First-person, second-person, third-person pronouns and common non-name words/phrases
_ENGLISH_PRONOUNS_AND_STOPWORDS: Set[str] = {
    "i", "me", "my", "mine", "myself",
    "we", "us", "our", "ours", "ourselves",
    "you", "your", "yours", "yourself", "yourselves",
    "he", "him", "his", "himself",
    "she", "her", "hers", "herself",
    "it", "its", "itself",
    "they", "them", "their", "theirs", "themselves",
    "this", "that", "these", "those",
    "who", "whom", "whose", "which", "what",
    "today", "tomorrow", "yesterday",
    "customer", "user", "client", "admin", "sir", "madam",
    "applicant", "borrower", "employee", "vendor", "candidate", "partner",
}

# Common Kannada / Hindi Romanized pronouns and grammatical/introducer phrases
_INDIC_CODE_MIXED_STOP_PHRASES: Set[str] = {
    "nanna", "naanu", "nanu", "hesaru", "nanna hesaru",
    "avaru", "ivaru", "nimma", "neevu", "alli", "iddini",
    "alli iddini", "vasistiddare", "alli vasistiddare",
    "mera", "naam", "mera naam", "main", "hum", "aap", "tum",
}

_PERSON_STOP_PHRASES: Set[str] = _ENGLISH_PRONOUNS_AND_STOPWORDS | _INDIC_CODE_MIXED_STOP_PHRASES

_GENERIC_LABEL_ECHO_PHRASES: Set[str] = {
    "address", "customer address", "home address", "residential address",
    "office address", "location", "name", "my name", "full name",
}

# Tokens that should be stripped from the edges of geographic spans when code-mixed
_EDGE_PARTICLES: Set[str] = {"avaru", "ivaru", "alli", "iddini", "vasistiddare", "near", "in", "at"}

# Indicators that distinguish a residential/street ADDRESS from a standalone LOCATION (city/state)
_ADDRESS_INDICATORS_RE = re.compile(
    r"(\d|,|\b(?:road|rd|street|st|lane|ln|avenue|ave|cross|main|layout|nagar|colony|"
    r"sector|phase|block|flat|apt|apartment|house|door|plot|floor|building|bldg|tower|"
    r"enclave|vihar|puram|ward|taluk|district|pin|pincode|opposite|opp|behind|beside)\b)",
    re.IGNORECASE,
)


class GLiNERDetectionEngine:
    """Reusable local CPU-compatible GLiNER NER engine."""

    def __init__(
        self,
        model_name: str = settings.gliner_model,
        confidence_threshold: float = settings.gliner_confidence_threshold,
        labels: Optional[List[str]] = None,
        local_files_only: bool = settings.gliner_local_files_only,
    ) -> None:
        self.model_name = model_name
        self.confidence_threshold = confidence_threshold
        self.labels = labels or list(settings.gliner_labels)
        self.local_files_only = local_files_only

        self.initialized = False
        self.error_message: Optional[str] = None
        self.model = self._load_model()

    def _load_model(self) -> GLiNER:
        """Load the pretrained GLiNER weights once for local CPU inference."""
        t0 = time.perf_counter()
        try:
            model = GLiNER.from_pretrained(
                self.model_name,
                local_files_only=self.local_files_only,
            )
            model.to("cpu")
            model.eval()
            self.initialized = True
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            logger.info(
                "GLiNERDetectionEngine initialized | model=%s | threshold=%.2f | load_ms=%.1f",
                self.model_name,
                self.confidence_threshold,
                elapsed_ms,
            )
            return model
        except Exception as exc:
            self.initialized = False
            self.error_message = f"{type(exc).__name__}: {exc}"
            logger.error(
                "Failed to initialize GLiNER model '%s': %s",
                self.model_name,
                self.error_message,
            )
            raise RuntimeError(
                f"Failed to load local GLiNER model '{self.model_name}'. "
                f"Ensure weights are downloaded or accessible. Error: {self.error_message}"
            ) from exc

    def get_status(self) -> Dict[str, object]:
        """Return initialization status for health checks."""
        return {
            "gliner_initialized": self.initialized,
            "gliner_status": "active" if self.initialized else "unavailable",
            "gliner_model": self.model_name,
        }

    @staticmethod
    def _chunk_text(text: str) -> List[Tuple[int, str]]:
        """Split long text into overlapping whitespace-aligned chunks with start offsets."""
        if len(text) <= _CHUNK_CHAR_LIMIT:
            return [(0, text)]

        chunks: List[Tuple[int, str]] = []
        start = 0
        text_len = len(text)

        while start < text_len:
            end = min(start + _CHUNK_CHAR_LIMIT, text_len)
            if end < text_len:
                # Prefer breaking on whitespace to avoid splitting words
                split_pos = text.rfind(" ", start, end)
                if split_pos > start + (_CHUNK_CHAR_LIMIT // 2):
                    end = split_pos

            chunks.append((start, text[start:end]))
            if end >= text_len:
                break
            next_start = max(end - _CHUNK_OVERLAP_CHARS, start + 1)
            # Align next_start to whitespace boundary if possible
            ws_pos = text.find(" ", next_start, end)
            if ws_pos != -1 and ws_pos + 1 < end:
                next_start = ws_pos + 1
            start = next_start

        return chunks

    def predict(self, text: str) -> List[DetectedEntity]:
        """Run local GLiNER inference and return entities with exact original-text offsets."""
        if not text or not text.strip():
            raise ValueError("Input text must not be empty.")

        if not self.initialized or self.model is None:
            raise RuntimeError("GLiNERDetectionEngine is not initialized.")

        t0 = time.perf_counter()
        raw_entities: List[DetectedEntity] = []
        seen_spans: Dict[Tuple[int, int, str], DetectedEntity] = {}

        try:
            with torch.no_grad():
                for chunk_offset, chunk_text in self._chunk_text(text):
                    predictions = self.model.predict_entities(
                        chunk_text,
                        self.labels,
                        threshold=self.confidence_threshold,
                    )
                    for pred in predictions:
                        local_start = int(pred["start"])
                        local_end = int(pred["end"])
                        global_start = chunk_offset + local_start
                        global_end = chunk_offset + local_end
                        if global_start < 0 or global_end <= global_start or global_end > len(text):
                            continue

                        canonical_label = normalize_entity_type(str(pred["label"]))
                        score = max(0.0, min(1.0, round(float(pred["score"]), 4)))

                        refined = self._postprocess_span(
                            text=text,
                            start=global_start,
                            end=global_end,
                            label=canonical_label,
                            score=score,
                        )
                        if refined is None:
                            continue

                        adj_start, adj_end, adj_label = refined
                        matched_text = text[adj_start:adj_end]
                        key = (adj_start, adj_end, adj_label)
                        entity = DetectedEntity(
                            entity_type=adj_label,
                            text=matched_text,
                            value=matched_text,
                            start=adj_start,
                            end=adj_end,
                            confidence=score,
                            source="GLiNER",
                            validation_note=None,
                        )
                        existing = seen_spans.get(key)
                        if existing is None or entity.confidence > existing.confidence:
                            seen_spans[key] = entity
        except Exception as exc:
            logger.exception("GLiNER inference failed: %s", type(exc).__name__)
            raise RuntimeError(f"GLiNER inference failed: {type(exc).__name__}") from exc

        raw_entities = sorted(seen_spans.values(), key=lambda item: (item.start, item.end))
        latency_ms = (time.perf_counter() - t0) * 1000.0
        logger.info(
            "GLiNER inference completed | input_length=%d | entities_detected=%d | latency_ms=%.1f",
            len(text),
            len(raw_entities),
            latency_ms,
        )
        return raw_entities

    @staticmethod
    def _trim_edge_particles(text: str, start: int, end: int) -> Tuple[int, int]:
        """Trim leading/trailing whitespace and code-mixed grammatical particles while preserving offsets."""
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1

        changed = True
        while changed and start < end:
            changed = False
            span = text[start:end]
            parts = span.split()
            if not parts:
                break
            if parts[0].lower().strip(".,;:") in _EDGE_PARTICLES:
                start += len(parts[0])
                while start < end and text[start].isspace():
                    start += 1
                changed = True
                continue
            if parts[-1].lower().strip(".,;:") in _EDGE_PARTICLES:
                end -= len(parts[-1])
                while end > start and text[end - 1].isspace():
                    end -= 1
                changed = True
        return start, end

    @classmethod
    def _postprocess_span(
        cls,
        text: str,
        start: int,
        end: int,
        label: str,
        score: float,
    ) -> Optional[Tuple[int, int, str]]:
        """Filter pronouns/non-name phrases and refine ADDRESS vs LOCATION classification."""
        adj_start, adj_end = cls._trim_edge_particles(text, start, end)
        if adj_end <= adj_start:
            return None

        span_text = text[adj_start:adj_end]
        normalized = " ".join(span_text.lower().strip(".,;:!?\"'").split())
        if not normalized:
            return None

        if normalized in _GENERIC_LABEL_ECHO_PHRASES:
            return None

        if label == "PERSON":
            # Reject single-character tokens (e.g. "I"), pronouns, and code-mixed introducers
            if len(normalized) <= 1 or normalized in _PERSON_STOP_PHRASES:
                return None
            # Reject spans composed entirely of stop words/pronouns
            words = normalized.split()
            if all(word in _PERSON_STOP_PHRASES for word in words):
                return None

        if label in ("ADDRESS", "LOCATION"):
            words = normalized.split()
            if all(word in _PERSON_STOP_PHRASES or word in _EDGE_PARTICLES for word in words):
                return None
            # A standalone city/place without street, digit, or comma indicators is a LOCATION, not ADDRESS
            if label == "ADDRESS" and not _ADDRESS_INDICATORS_RE.search(span_text):
                label = "LOCATION"
            # Reject all-lowercase common nouns (e.g. "healthcare", "education") misclassified as LOCATION
            if label == "LOCATION" and not any(ch.isupper() or ch.isdigit() for ch in span_text):
                return None

        return adj_start, adj_end, label
