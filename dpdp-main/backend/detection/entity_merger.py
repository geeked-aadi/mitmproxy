"""Entity merging and overlap resolution across Presidio and GLiNER."""

from typing import Dict, List, Tuple

from detection.entity_mapper import get_entity_priority, normalize_entity_type
from schemas.detection_schema import DetectedEntity


class EntityMerger:
    """Merges detections from Presidio and GLiNER while resolving duplicates and overlaps."""

    @staticmethod
    def _spans_overlap(a: DetectedEntity, b: DetectedEntity) -> bool:
        return a.start < b.end and b.start < a.end

    @staticmethod
    def _normalize_entity(entity: DetectedEntity, original_text: str) -> DetectedEntity:
        canonical = normalize_entity_type(entity.entity_type)
        exact_text = original_text[entity.start : entity.end]
        return entity.model_copy(
            update={
                "entity_type": canonical,
                "text": exact_text,
                "value": exact_text,
            }
        )

    def merge(
        self,
        original_text: str,
        presidio_entities: List[DetectedEntity],
        gliner_entities: List[DetectedEntity],
    ) -> List[DetectedEntity]:
        """Merge Presidio and GLiNER detections into a single sorted, non-overlapping list."""
        combined = [
            self._normalize_entity(item, original_text)
            for item in (*presidio_entities, *gliner_entities)
            if 0 <= item.start < item.end <= len(original_text)
        ]

        # Step 1: Deduplicate identical (start, end, entity_type) keeping highest confidence
        deduped: Dict[Tuple[int, int, str], DetectedEntity] = {}
        for item in combined:
            key = (item.start, item.end, item.entity_type)
            existing = deduped.get(key)
            if existing is None or item.confidence > existing.confidence:
                deduped[key] = item

        # Step 2: Resolve overlapping spans using entity-priority rules, then span length, then confidence
        # Structured IDs (PAN, AADHAAR, GSTIN, etc.) outrank generic NER labels;
        # ADDRESS outranks LOCATION when both cover overlapping geographic text.
        ranked = sorted(
            deduped.values(),
            key=lambda item: (
                -get_entity_priority(item.entity_type),
                -(item.end - item.start),
                -round(item.confidence, 4),
                item.start,
            ),
        )

        selected: List[DetectedEntity] = []
        for candidate in ranked:
            if not any(self._spans_overlap(candidate, kept) for kept in selected):
                selected.append(candidate)

        selected.sort(key=lambda item: (item.start, item.end))
        return selected
