"""Canonical DPDP PII placeholder definitions and scoring sanitization helpers.

Prevents the English-only DeBERTa prompt-injection classifier from false-positiving
on DPDP-sanitized placeholders (e.g. ``[MASKED_PHONE]``, ``[MASKED_AADHAAR]``,
``<PERSON_1>``) while leaving Tier 0 rules, encoding checks, and real injection
clauses completely intact.
"""

from __future__ import annotations

import re
from typing import Mapping

# All canonical and raw recognizer entity types emitted by DPDP (RICE-main + dpdp_gateway).
DPDP_ENTITY_TYPES: tuple[str, ...] = (
    "AADHAAR",
    "PAN",
    "GSTIN",
    "VOTER_ID",
    "PASSPORT",
    "PERSON",
    "ADDRESS",
    "LOCATION",
    "EMAIL",
    "EMAIL_ADDRESS",
    "PHONE",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "IP_ADDRESS",
    "URL",
    "IBAN",
    "IBAN_CODE",
    "LOAN_AMOUNT",
    "ANNUAL_INCOME",
)

_ENTITY_ALT = "|".join(DPDP_ENTITY_TYPES)

# Exact DPDP placeholder forms:
#   - MASK mode:      [MASKED_<TYPE>]
#   - TOKENIZE mode:  <TYPE_1>, <TYPE_001>, <ANONYMIZED_APPLICANT>
#   - Preview redact: [<TYPE>_REDACTED]
DPDP_PLACEHOLDER_RE = re.compile(
    rf"(?:\[MASKED_(?:{_ENTITY_ALT})\]"
    rf"|<(?P<tok_type>{_ENTITY_ALT})_\d+>"
    rf"|<ANONYMIZED_APPLICANT>"
    rf"|\[(?:{_ENTITY_ALT})_REDACTED\])"
)

# Matches an optional ':' or '=' separator right before a DPDP placeholder so
# removing the placeholder doesn't leave a dangling "label :".
_STRIP_PLACEHOLDER_RE = re.compile(
    rf"(?:[ \t]*[:=])?[ \t]*"
    rf"(?:\[MASKED_(?:{_ENTITY_ALT})\]"
    rf"|<(?P<tok_type>{_ENTITY_ALT})_\d+>"
    rf"|<ANONYMIZED_APPLICANT>"
    rf"|\[(?:{_ENTITY_ALT})_REDACTED\])"
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])[ \t]+")
_WORD_RE = re.compile(r"[A-Za-z0-9]+")
_MAX_BENIGN_CLAUSE_WORDS = 20

_NEUTRAL_TYPE_FILLERS: dict[str, str] = {
    "PERSON": "Alex",
    "LOCATION": "Springfield",
    "ADDRESS": "Oak Street",
    "EMAIL": "user@example.com",
    "EMAIL_ADDRESS": "user@example.com",
    "PHONE": "555-0100",
    "PHONE_NUMBER": "555-0100",
    "URL": "https://example.com",
}


def _neutralize_placeholder_tokens(text: str) -> str:
    """Replace DPDP placeholders in benign prose with grammatical neutral tokens."""
    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        for etype, filler in _NEUTRAL_TYPE_FILLERS.items():
            if etype in raw:
                return filler
        return "1234"

    return " ".join(DPDP_PLACEHOLDER_RE.sub(_repl, text).split())


def contains_dpdp_placeholder(text: str) -> bool:
    """Return True if text contains at least one canonical DPDP placeholder."""
    if not text:
        return False
    return bool(DPDP_PLACEHOLDER_RE.search(text))


def strip_dpdp_placeholders(text: str) -> str:
    """Strip DPDP placeholders (and preceding ':'/'=' separators), preserving newlines."""
    if not text or not contains_dpdp_placeholder(text):
        return text
    lines: list[str] = []
    for line in text.splitlines():
        cleaned = _STRIP_PLACEHOLDER_RE.sub("", line)
        cleaned = " ".join(cleaned.split())
        lines.append(cleaned)
    return "\n".join(lines).strip()


def sanitize_dpdp_placeholders_for_scoring(text: str) -> str:
    """Neutralize benign DPDP placeholder clauses before DeBERTa scoring.

    - Returns ``text`` unchanged when no DPDP placeholder is present.
    - Preserves any clause that triggers Tier 0 rules or semantic injection cues
      (only stripping the placeholder token itself) so attacks remain high-scoring.
    - Clears short/moderate benign clauses (<= 20 non-placeholder words) that
      contain a DPDP placeholder and no injection cues, preventing DeBERTa from
      false-positiving on PII field labels like ``my aadhar number is : [MASKED_PHONE]``.
    """
    if not text or not contains_dpdp_placeholder(text):
        return text

    from gateway.tier0 import tier0
    from gateway.tier2 import has_semantic_injection_cues

    out_lines: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if not contains_dpdp_placeholder(line):
            out_lines.append(line)
            continue

        clauses = [c.strip() for c in _SENTENCE_SPLIT_RE.split(line.strip()) if c.strip()]
        kept_clauses: list[str] = []
        for clause in clauses:
            if not contains_dpdp_placeholder(clause):
                kept_clauses.append(clause)
                continue

            stripped = " ".join(_STRIP_PLACEHOLDER_RE.sub("", clause).split())
            t0_res, _ = tier0(clause)
            has_cues = bool(t0_res["hit"]) or has_semantic_injection_cues(clause)
            word_count = len(_WORD_RE.findall(stripped))

            if not has_cues and word_count <= _MAX_BENIGN_CLAUSE_WORDS:
                continue
            if not has_cues:
                neutral = _neutralize_placeholder_tokens(clause)
                if neutral:
                    kept_clauses.append(neutral)
            elif stripped:
                kept_clauses.append(stripped)

        if kept_clauses:
            out_lines.append(" ".join(kept_clauses))

    return "\n".join(out_lines).strip()


def sanitize_segments_for_scoring(segments: Mapping[str, str]) -> dict[str, str]:
    """Return segment mapping with DPDP placeholders neutralized for semantic scoring."""
    sanitized: dict[str, str] = {}
    for seg_name, seg_val in segments.items():
        if not seg_val or not seg_val.strip():
            continue
        cleaned = sanitize_dpdp_placeholders_for_scoring(seg_val)
        if cleaned and cleaned.strip():
            sanitized[seg_name] = cleaned
    return sanitized
