"""Request-scoped typed placeholder generator for detected PII entities."""

from collections import defaultdict
from typing import Dict, Tuple


class PlaceholderGenerator:
    """Generates consistent, request-scoped typed placeholders (e.g. <PERSON_1>, <PAN_1>)."""

    def __init__(self) -> None:
        self._counters: Dict[str, int] = defaultdict(int)
        self._entity_counts: Dict[str, int] = defaultdict(int)
        self._value_to_placeholder: Dict[Tuple[str, str], str] = {}
        self._placeholder_to_original: Dict[str, str] = {}

    @staticmethod
    def normalize_for_matching(entity_type: str, value: str) -> str:
        """Normalize an entity value for intra-request deduplication without altering stored original."""
        canonical_type = entity_type.strip().upper()
        collapsed = " ".join(value.split())

        if canonical_type == "EMAIL":
            return collapsed.lower()
        if canonical_type == "AADHAAR":
            return collapsed.replace(" ", "").replace("-", "")
        if canonical_type in ("PAN", "GSTIN", "VOTER_ID", "PASSPORT", "IBAN"):
            return collapsed.upper()
        if canonical_type in ("PERSON", "ADDRESS", "LOCATION"):
            return collapsed.casefold()
        return collapsed

    def get_or_create_placeholder(self, entity_type: str, original_value: str) -> str:
        """Return an existing placeholder for identical values in this request, or create a new one."""
        canonical_type = entity_type.strip().upper()
        norm_key = self.normalize_for_matching(canonical_type, original_value)
        lookup_key = (canonical_type, norm_key)

        self._entity_counts[canonical_type] += 1

        existing = self._value_to_placeholder.get(lookup_key)
        if existing is not None:
            return existing

        self._counters[canonical_type] += 1
        placeholder = f"<{canonical_type}_{self._counters[canonical_type]}>"
        self._value_to_placeholder[lookup_key] = placeholder
        self._placeholder_to_original[placeholder] = original_value
        return placeholder

    def get_mapping(self) -> Dict[str, str]:
        """Return a copy of the placeholder-to-original mapping for this request."""
        return dict(self._placeholder_to_original)

    def get_entity_counts(self) -> Dict[str, int]:
        """Return per-entity-type counts for this request."""
        return dict(self._entity_counts)
