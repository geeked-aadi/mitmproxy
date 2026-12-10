"""Entity normalization and priority mapping for consistent gateway output."""

from typing import Dict

# Canonical entity mapping from Presidio / GLiNER names to Gateway standard names
ENTITY_TYPE_MAP: Dict[str, str] = {
    # Indian-specific entities
    "AADHAAR": "AADHAAR",
    "PAN": "PAN",
    "GSTIN": "GSTIN",
    "VOTER_ID": "VOTER_ID",
    "PASSPORT": "PASSPORT",
    # Local NER (GLiNER) entities
    "PERSON": "PERSON",
    "ADDRESS": "ADDRESS",
    "LOCATION": "LOCATION",
    # Standard PII entities
    "EMAIL_ADDRESS": "EMAIL",
    "EMAIL": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "PHONE": "PHONE",
    "CREDIT_CARD": "CREDIT_CARD",
    "IP_ADDRESS": "IP_ADDRESS",
    "URL": "URL",
    "IBAN_CODE": "IBAN",
}

# Tie-breaker priority when two recognizers match overlapping spans
ENTITY_PRIORITY: Dict[str, int] = {
    "GSTIN": 100,
    "AADHAAR": 95,
    "PAN": 90,
    "VOTER_ID": 85,
    "PASSPORT": 80,
    "CREDIT_CARD": 78,
    "EMAIL": 76,
    "PHONE": 74,
    "PERSON": 70,
    "ADDRESS": 68,
    "LOCATION": 60,
    "IBAN": 55,
    "IP_ADDRESS": 50,
    "URL": 40,
}


def normalize_entity_type(raw_entity_type: str) -> str:
    """Map a recognizer's entity name to the canonical Privacy Gateway entity name."""
    upper_name = raw_entity_type.strip().upper()
    return ENTITY_TYPE_MAP.get(upper_name, upper_name)


def get_entity_priority(entity_type: str) -> int:
    """Return tie-breaking priority for overlap resolution."""
    return ENTITY_PRIORITY.get(entity_type, 10)
