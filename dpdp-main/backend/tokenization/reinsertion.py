"""Local single-pass placeholder reinsertion for LLM responses (Milestone 6)."""

from dataclasses import dataclass
import logging
import re
from typing import Dict, List, Optional, Tuple

from tokenization.mapping_manager import MappingManager

logger = logging.getLogger("privacy_gateway.reinsertion")

# Matches canonical typed placeholders like <PERSON_1>, <PAN_1>, <VOTER_ID_2>, <PERSON_001>, and <ANONYMIZED_APPLICANT>
_PLACEHOLDER_PATTERN = re.compile(r"<[A-Z][A-Z0-9_]*_\d+>|<ANONYMIZED_APPLICANT>")


@dataclass(frozen=True)
class ReinsertionResult:
    """Result of restoring original PII values from an LLM response locally."""

    restored_text: str
    restored_count: int
    unknown_placeholders: Tuple[str, ...]
    unknown_count: int
    reinsertion_status: str


class PlaceholderReinserter:
    """Restores typed placeholders locally in a single pass without exposing mappings."""

    @staticmethod
    def reinsert_from_mapping(
        llm_response: str,
        mapping: Dict[str, str],
    ) -> ReinsertionResult:
        """Perform single-pass regex replacement using a request-specific mapping."""
        if not llm_response:
            return ReinsertionResult(
                restored_text="",
                restored_count=0,
                unknown_placeholders=(),
                unknown_count=0,
                reinsertion_status="no_placeholders",
            )

        restored_count = 0
        unknown_tokens: List[str] = []

        # Expand mapping support for normalized padded keys (e.g. <PERSON_001> <-> <PERSON_1>)
        lookup_map = dict(mapping)
        if "<PERSON_1>" in lookup_map and "<ANONYMIZED_APPLICANT>" not in lookup_map:
            lookup_map["<ANONYMIZED_APPLICANT>"] = lookup_map["<PERSON_1>"]

        def _replace(match: re.Match[str]) -> str:
            nonlocal restored_count
            token = match.group(0)
            if token in lookup_map:
                restored_count += 1
                return lookup_map[token]
            # Try unpadded normalization: <PERSON_001> -> <PERSON_1>
            norm_token = re.sub(r"_0*(\d+)>", r"_\1>", token)
            if norm_token in lookup_map:
                restored_count += 1
                return lookup_map[norm_token]
            # Try padded lookup if mapping has unpadded keys
            m_num = re.search(r"_(\d+)>$", token)
            if m_num:
                num = int(m_num.group(1))
                prefix = token[:m_num.start()]
                for pad_fmt in (f"{prefix}_{num:02d}>", f"{prefix}_{num:03d}>"):
                    if pad_fmt in lookup_map:
                        restored_count += 1
                        return lookup_map[pad_fmt]
            unknown_tokens.append(token)
            return token

        # Single-pass re.sub prevents double replacement if original PII contains '<...>'
        restored_text = _PLACEHOLDER_PATTERN.sub(_replace, llm_response)
        unknown_count = len(unknown_tokens)

        if restored_count > 0 and unknown_count == 0:
            status = "completed"
        elif restored_count > 0 and unknown_count > 0:
            status = "partial"
        elif restored_count == 0 and unknown_count > 0:
            status = "unknown_placeholders_only"
        else:
            status = "no_placeholders"

        return ReinsertionResult(
            restored_text=restored_text,
            restored_count=restored_count,
            unknown_placeholders=tuple(unknown_tokens),
            unknown_count=unknown_count,
            reinsertion_status=status,
        )

    def reinsert(
        self,
        llm_response: str,
        request_id: str,
        mapping_manager: MappingManager,
        enterprise_id: Optional[str] = None,
    ) -> ReinsertionResult:
        """Retrieve and decrypt the request-specific mapping, then restore placeholders locally."""
        if not request_id or not request_id.strip():
            raise ValueError("request_id must not be empty.")

        mapping = mapping_manager.retrieve_mapping(request_id, enterprise_id=enterprise_id)
        result = self.reinsert_from_mapping(llm_response, mapping)

        logger.info(
            "Local reinsertion completed | request_id=%s | restored_count=%d | unknown_count=%d | status=%s",
            request_id,
            result.restored_count,
            result.unknown_count,
            result.reinsertion_status,
        )
        return result
