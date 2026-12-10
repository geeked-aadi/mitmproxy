"""Factory for registering custom Indian and standard PII recognizers."""

from typing import List, Optional

from presidio_analyzer import EntityRecognizer

from detection.india_recognizers import (
    AadhaarRecognizer,
    GstinRecognizer,
    PanRecognizer,
    PassportRecognizer,
    VoterIdRecognizer,
)


def get_india_recognizers(voter_id_patterns: Optional[List[str]] = None) -> List[EntityRecognizer]:
    """Instantiate all India-specific Presidio recognizers."""
    return [
        AadhaarRecognizer(),
        PanRecognizer(),
        GstinRecognizer(),
        VoterIdRecognizer(regex_patterns=voter_id_patterns),
        PassportRecognizer(),
    ]
