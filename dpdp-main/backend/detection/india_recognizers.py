"""India-specific Presidio PatternRecognizers for DPDP Privacy Gateway.

Note:
    Pattern matching and structural checks identify potential PII formats.
    They do not perform government database verification.
"""

import re
from typing import List, Optional

from presidio_analyzer import Pattern, PatternRecognizer

from utils.validators import (
    validate_aadhaar_structure,
    validate_gstin_structure,
    validate_pan_structure,
)


_STRICT_CASE_FLAGS = re.DOTALL | re.MULTILINE


class AadhaarRecognizer(PatternRecognizer):
    """Detects 12-digit Indian Aadhaar numbers in compact, spaced, or hyphenated formats."""

    PATTERNS = [
        Pattern(
            name="aadhaar_hyphenated",
            regex=r"\b\d{4}-\d{4}-\d{4}\b",
            score=0.75,
        ),
        Pattern(
            name="aadhaar_spaced",
            regex=r"\b\d{4}\s\d{4}\s\d{4}\b",
            score=0.75,
        ),
        Pattern(
            name="aadhaar_compact",
            regex=r"(?<!\d)\d{12}(?!\d)",
            score=0.60,
        ),
    ]

    CONTEXT = ["aadhaar", "aadhar", "uid", "uidai", "vid"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="AADHAAR",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            name="IndiaAadhaarRecognizer",
            global_regex_flags=_STRICT_CASE_FLAGS,
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        """Boost confidence if Verhoeff checksum passes; keep format matches for synthetic IDs."""
        result = validate_aadhaar_structure(pattern_text)
        if result.structurally_valid and result.checksum_valid:
            return True
        return None


class PanRecognizer(PatternRecognizer):
    """Detects Indian Permanent Account Number (PAN) in ABCDE1234F format."""

    PATTERNS = [
        Pattern(
            name="pan_standard",
            regex=r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])",
            score=0.80,
        ),
    ]

    CONTEXT = ["pan", "permanent account", "income tax", "pan card", "panno"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="PAN",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            name="IndiaPanRecognizer",
            global_regex_flags=_STRICT_CASE_FLAGS,
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        """Boost confidence when the 4th character is a recognized PAN holder category."""
        result = validate_pan_structure(pattern_text)
        if result.structurally_valid:
            return True
        return None


class GstinRecognizer(PatternRecognizer):
    """Detects 15-character Indian Goods and Services Tax Identification Number (GSTIN)."""

    PATTERNS = [
        Pattern(
            name="gstin_standard",
            regex=r"(?<![A-Z0-9])[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Z0-9])",
            score=0.85,
        ),
    ]

    CONTEXT = ["gst", "gstin", "gst no", "goods and services tax", "taxpayer"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="GSTIN",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            name="IndiaGstinRecognizer",
            global_regex_flags=_STRICT_CASE_FLAGS,
        )

    def validate_result(self, pattern_text: str) -> Optional[bool]:
        """Boost confidence if state code, embedded PAN, and check digit are all valid."""
        result = validate_gstin_structure(pattern_text)
        if result.structurally_valid and result.checksum_valid:
            return True
        return None


class VoterIdRecognizer(PatternRecognizer):
    """Detects Indian Voter ID (EPIC) numbers with configurable regex patterns."""

    DEFAULT_PATTERNS = [
        r"(?<![A-Z0-9])[A-Z]{3}[0-9]{7}(?![A-Z0-9])",
    ]

    CONTEXT = ["voter", "epic", "voter id", "election", "electoral"]

    def __init__(self, regex_patterns: Optional[List[str]] = None) -> None:
        raw_patterns = regex_patterns or self.DEFAULT_PATTERNS
        patterns = [
            Pattern(
                name=f"voter_id_pattern_{idx}",
                regex=regex,
                score=0.70,
            )
            for idx, regex in enumerate(raw_patterns)
        ]
        super().__init__(
            supported_entity="VOTER_ID",
            patterns=patterns,
            context=self.CONTEXT,
            supported_language="en",
            name="IndiaVoterIdRecognizer",
            global_regex_flags=_STRICT_CASE_FLAGS,
        )


class PassportRecognizer(PatternRecognizer):
    """Detects common Indian passport number formats (e.g., N1234567)."""

    PATTERNS = [
        Pattern(
            name="indian_passport_standard",
            regex=r"(?<![A-Z0-9])[A-Z][0-9]{7}(?![A-Z0-9])",
            score=0.65,
        ),
    ]

    CONTEXT = ["passport", "passport no", "passport number", "travel document"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="PASSPORT",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            name="IndiaPassportRecognizer",
            global_regex_flags=_STRICT_CASE_FLAGS,
        )
