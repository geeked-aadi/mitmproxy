"""PII tokenization, irreversible masking, and outbound leakage validation."""

from dataclasses import dataclass
import logging
import re
from typing import Dict, List, Optional, Sequence, Tuple

from detection.entity_mapper import get_entity_priority
from schemas.detection_schema import DetectedEntity
from tokenization.placeholder_generator import PlaceholderGenerator

logger = logging.getLogger("privacy_gateway.tokenizer")


class LeakageValidationError(RuntimeError):
    """Raised when a protected PII value is still detected in the sanitized output."""


@dataclass(frozen=True)
class TokenizationResult:
    """Result of transforming detected PII entities in a single request."""

    sanitized_text: str
    total_entities: int
    entity_counts: Dict[str, int]
    placeholder_to_original: Dict[str, str]
    leakage_validated: bool


class PIITokenizer:
    """Applies TOKENIZE / MASK / ALLOW transformations in a unified single pass over original offsets."""

    @staticmethod
    def _resolve_overlaps_with_actions(
        items: List[Tuple[DetectedEntity, str]],
    ) -> List[Tuple[DetectedEntity, str]]:
        """Resolve any overlapping spans deterministically while preserving paired actions."""
        if len(items) <= 1:
            return list(items)

        sorted_by_pos = sorted(items, key=lambda pair: (pair[0].start, pair[0].end))
        has_overlap = any(
            sorted_by_pos[i][0].start < sorted_by_pos[i - 1][0].end
            for i in range(1, len(sorted_by_pos))
        )
        if not has_overlap:
            return sorted_by_pos

        logger.warning(
            "Overlapping spans detected during tokenization; resolving deterministically | candidate_count=%d",
            len(items),
        )
        ranked = sorted(
            items,
            key=lambda pair: (
                -get_entity_priority(pair[0].entity_type),
                -(pair[0].end - pair[0].start),
                -round(pair[0].confidence, 4),
                pair[0].start,
            ),
        )
        selected: List[Tuple[DetectedEntity, str]] = []
        for candidate, action in ranked:
            if not any(
                candidate.start < kept.end and kept.start < candidate.end
                for kept, _ in selected
            ):
                selected.append((candidate, action))

        selected.sort(key=lambda pair: (pair[0].start, pair[0].end))
        return selected

    @staticmethod
    def _validate_no_leakage(
        sanitized_text: str,
        placeholder_to_original: Dict[str, str],
        protected_values: Sequence[str],
    ) -> None:
        """Verify that no tokenized or masked PII value remains in the sanitized output."""
        for placeholder in placeholder_to_original:
            if placeholder not in sanitized_text:
                logger.error("Leakage validation failed: expected placeholder missing from output")
                raise LeakageValidationError(
                    "Tokenization leakage validation failed: expected placeholder missing."
                )

        for original_value in protected_values:
            if not original_value:
                continue
            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(original_value)}(?![A-Za-z0-9_])")
            if pattern.search(sanitized_text):
                logger.error("Leakage validation failed: protected PII value still present in output")
                raise LeakageValidationError(
                    "Tokenization leakage validation failed: sensitive value remained in sanitized text."
                )

        logger.info(
            "Leakage validation passed | unique_tokens=%d | protected_values=%d",
            len(placeholder_to_original),
            len(protected_values),
        )

    def tokenize(
        self,
        text: str,
        entities: List[DetectedEntity],
        entity_actions: Optional[Sequence[str]] = None,
    ) -> TokenizationResult:
        """Transform detected entities in one pass using original character offsets."""
        if not text or not text.strip():
            raise ValueError("Input text must not be empty.")

        if not entities:
            return TokenizationResult(
                sanitized_text=text,
                total_entities=0,
                entity_counts={},
                placeholder_to_original={},
                leakage_validated=True,
            )

        if entity_actions is not None and len(entity_actions) != len(entities):
            raise ValueError("entity_actions length must match entities length.")

        paired: List[Tuple[DetectedEntity, str]] = []
        for idx, entity in enumerate(entities):
            if 0 <= entity.start < entity.end <= len(text):
                action = entity_actions[idx] if entity_actions is not None else "TOKENIZE"
                paired.append((entity, action))

        ordered = self._resolve_overlaps_with_actions(paired)

        generator = PlaceholderGenerator()
        parts: List[str] = []
        cursor = 0
        protected_values: List[str] = []
        entity_counts: Dict[str, int] = {}
        transformed_count = 0

        for entity, action in ordered:
            if entity.start < cursor:
                continue
            original_slice = text[entity.start : entity.end]
            canonical_type = entity.entity_type.strip().upper()
            parts.append(text[cursor : entity.start])

            if action == "ALLOW":
                parts.append(original_slice)
            elif action == "MASK":
                parts.append(f"[MASKED_{canonical_type}]")
                protected_values.append(original_slice)
                entity_counts[canonical_type] = entity_counts.get(canonical_type, 0) + 1
                transformed_count += 1
            else:
                # TOKENIZE (default)
                placeholder = generator.get_or_create_placeholder(canonical_type, original_slice)
                parts.append(placeholder)
                protected_values.append(original_slice)
                entity_counts[canonical_type] = entity_counts.get(canonical_type, 0) + 1
                transformed_count += 1

            cursor = entity.end

        parts.append(text[cursor:])
        sanitized_text = "".join(parts)

        mapping = generator.get_mapping()

        # Zero-leakage enforcement: replace any remaining verbatim occurrences of protected values
        # (e.g. repeated names, identifiers, or addresses missed by partial NER coverage in other sections)
        for placeholder, original_value in mapping.items():
            if original_value and original_value in sanitized_text:
                pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(original_value)}(?![A-Za-z0-9_])")
                sanitized_text = pattern.sub(placeholder, sanitized_text)

        for entity, action in ordered:
            if action == "MASK":
                orig_slice = text[entity.start : entity.end]
                canonical_type = entity.entity_type.strip().upper()
                if orig_slice and orig_slice in sanitized_text:
                    pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(orig_slice)}(?![A-Za-z0-9_])")
                    sanitized_text = pattern.sub(f"[MASKED_{canonical_type}]", sanitized_text)

        self._validate_no_leakage(sanitized_text, mapping, protected_values)

        return TokenizationResult(
            sanitized_text=sanitized_text,
            total_entities=transformed_count,
            entity_counts=entity_counts,
            placeholder_to_original=mapping,
            leakage_validated=True,
        )
