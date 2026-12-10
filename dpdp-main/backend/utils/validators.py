"""Structural and format validators for Indian PII identifiers.

IMPORTANT:
    Format matching and structural/checksum validation are strictly distinct
    from actual identity verification. None of these functions verify whether
    an identifier is officially issued or active in any government database.
"""

from dataclasses import dataclass
import re
from typing import Dict, Optional

# Verhoeff algorithm lookup tables for Aadhaar checksum validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_PAN_ENTITY_TYPES: Dict[str, str] = {
    "P": "Individual",
    "C": "Company",
    "H": "Hindu Undivided Family (HUF)",
    "F": "Firm",
    "A": "Association of Persons (AOP)",
    "T": "Trust",
    "B": "Body of Individuals (BOI)",
    "L": "Local Authority",
    "J": "Artificial Juridical Person",
    "G": "Government",
}

_GSTIN_VALID_STATE_CODES = {f"{i:02d}" for i in range(1, 39)} | {"97", "99"}
_GSTIN_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

_PAN_REGEX = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")
_AADHAAR_DIGITS_REGEX = re.compile(r"^[0-9]{12}$")
_GSTIN_REGEX = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")
_VOTER_ID_REGEX = re.compile(r"^[A-Z]{3}[0-9]{7}$")
_PASSPORT_REGEX = re.compile(r"^[A-Z][0-9]{7}$")


@dataclass(frozen=True)
class ValidationResult:
    """Result of format and structural validation (not identity verification)."""

    format_valid: bool
    structurally_valid: bool
    checksum_valid: Optional[bool]
    note: str


def is_valid_verhoeff(number: str) -> bool:
    """Verify the Verhoeff checksum on a numeric string."""
    if not number or not number.isdigit():
        return False
    c = 0
    for idx, digit_char in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(digit_char)]]
    return c == 0


def normalize_aadhaar_digits(raw_value: str) -> str:
    """Strip spaces and hyphens from an Aadhaar-formatted string."""
    return raw_value.replace(" ", "").replace("-", "")


def validate_aadhaar_structure(raw_value: str) -> ValidationResult:
    """Validate Aadhaar format and Verhoeff checksum separately from detection."""
    digits = normalize_aadhaar_digits(raw_value)
    if not _AADHAAR_DIGITS_REGEX.match(digits):
        return ValidationResult(
            format_valid=False,
            structurally_valid=False,
            checksum_valid=False,
            note="invalid_format",
        )

    starts_valid = digits[0] not in ("0", "1")
    verhoeff_ok = is_valid_verhoeff(digits)
    if starts_valid and verhoeff_ok:
        return ValidationResult(
            format_valid=True,
            structurally_valid=True,
            checksum_valid=True,
            note="format_and_verhoeff_checksum_valid",
        )

    return ValidationResult(
        format_valid=True,
        structurally_valid=False,
        checksum_valid=verhoeff_ok,
        note="format_match_only",
    )


def validate_pan_structure(raw_value: str) -> ValidationResult:
    """Validate PAN format and 4th-character entity-type code."""
    if not _PAN_REGEX.match(raw_value):
        return ValidationResult(
            format_valid=False,
            structurally_valid=False,
            checksum_valid=None,
            note="invalid_format",
        )

    fourth_char = raw_value[3]
    known_type = fourth_char in _PAN_ENTITY_TYPES
    return ValidationResult(
        format_valid=True,
        structurally_valid=known_type,
        checksum_valid=None,
        note="format_and_holder_code_valid" if known_type else "format_match_only",
    )


def is_valid_gstin_checksum(gstin: str) -> bool:
    """Compute and verify the 15th check digit of a GSTIN."""
    if len(gstin) != 15:
        return False
    factor = 2
    total = 0
    mod = len(_GSTIN_CHARSET)

    for char in reversed(gstin[:14]):
        code_point = _GSTIN_CHARSET.find(char)
        if code_point == -1:
            return False
        addend = factor * code_point
        factor = 1 if factor == 2 else 2
        addend = (addend // mod) + (addend % mod)
        total += addend

    remainder = total % mod
    check_code_point = (mod - remainder) % mod
    return gstin[14] == _GSTIN_CHARSET[check_code_point]


def validate_gstin_structure(raw_value: str) -> ValidationResult:
    """Validate 15-character GSTIN format, state code, embedded PAN, and check digit."""
    if not _GSTIN_REGEX.match(raw_value):
        return ValidationResult(
            format_valid=False,
            structurally_valid=False,
            checksum_valid=False,
            note="invalid_format",
        )

    state_valid = raw_value[:2] in _GSTIN_VALID_STATE_CODES
    pan_part = raw_value[2:12]
    pan_valid = _PAN_REGEX.match(pan_part) is not None
    checksum_ok = is_valid_gstin_checksum(raw_value)

    if state_valid and pan_valid and checksum_ok:
        return ValidationResult(
            format_valid=True,
            structurally_valid=True,
            checksum_valid=True,
            note="format_and_checksum_valid",
        )

    return ValidationResult(
        format_valid=True,
        structurally_valid=state_valid and pan_valid,
        checksum_valid=checksum_ok,
        note="format_and_structure_match" if (state_valid and pan_valid) else "format_match_only",
    )


def validate_voter_id_structure(raw_value: str) -> ValidationResult:
    """Validate standard 10-character EPIC Voter ID format."""
    if _VOTER_ID_REGEX.match(raw_value):
        return ValidationResult(
            format_valid=True,
            structurally_valid=True,
            checksum_valid=None,
            note="format_match_only",
        )
    return ValidationResult(
        format_valid=False,
        structurally_valid=False,
        checksum_valid=None,
        note="invalid_format",
    )


def validate_passport_structure(raw_value: str) -> ValidationResult:
    """Validate common Indian passport number format (not government verification)."""
    if _PASSPORT_REGEX.match(raw_value):
        return ValidationResult(
            format_valid=True,
            structurally_valid=True,
            checksum_valid=None,
            note="format_match_only",
        )
    return ValidationResult(
        format_valid=False,
        structurally_valid=False,
        checksum_valid=None,
        note="invalid_format",
    )
