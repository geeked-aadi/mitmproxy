"""Contextual recognizer for business fields (LOAN_AMOUNT and ANNUAL_INCOME).

Uses field labels, nearby currency symbols, and tabular headers to avoid
classifying arbitrary numeric values (dates, zip codes, quantities) as financial fields.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from schemas.detection_schema import DetectedEntity

# Financial amount pattern: supports Indian numbering (15,00,000), standard (1,500,000), plain (50000),
# or unit suffixes like "25 Lakhs", "5.5 Crores", "12 LPA".
_CURRENCY_PREFIX = r"(?:₹|Rs\.?|INR|\$|USD)\s*"
_AMOUNT_NUMERIC = r"\d{1,3}(?:,\d{2,3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?"
_UNIT_SUFFIX = r"(?:\s*(?:lakhs?|crores?|lac|cr|lpa|k|m|million|billion|per\s+annum|p\.a\.))?"

# Contextual keyword definitions
_LOAN_KEYWORDS = [
    r"loan\s+amount",
    r"sanctioned\s+amount",
    r"disbursed\s+amount",
    r"principal\s+amount",
    r"borrowed\s+amount",
    r"credit\s+facility",
    r"loan\s+applied",
    r"applied\s+loan",
    r"sanctioned\s+loan",
    r"total\s+loan",
    r"requested\s+principal",
    r"loan\s+requested",
    r"requested\s+loan",
    r"home\s+loan",
    r"personal\s+loan",
    r"auto\s+loan",
    r"car\s+loan",
    r"loan",
]

_INCOME_KEYWORDS = [
    r"annual\s+income",
    r"yearly\s+income",
    r"gross\s+income",
    r"net\s+income",
    r"annual\s+salary",
    r"yearly\s+salary",
    r"gross\s+salary",
    r"annual\s+ctc",
    r"total\s+ctc",
    r"ctc",
    r"itr\s+income",
    r"annual\s+compensation",
    r"annual\s+turnover",
    r"yearly\s+turnover",
    r"income\s+per\s+annum",
]


class BusinessFieldRecognizer:
    """Detects LOAN_AMOUNT and ANNUAL_INCOME only when substantiated by context."""

    def __init__(self, proximity_window: int = 50):
        self.proximity_window = proximity_window

        # Compile labeled patterns (e.g. "Loan Amount: ₹15,00,000" or "Annual Income = 8,50,000")
        loan_kw_pattern = "|".join(_LOAN_KEYWORDS)
        income_kw_pattern = "|".join(_INCOME_KEYWORDS)

        self.loan_direct_re = re.compile(
            rf"\b({loan_kw_pattern})\s*(?:is|of|=|:|-|\bis\b)?\s*({_CURRENCY_PREFIX}(?:{_AMOUNT_NUMERIC}){_UNIT_SUFFIX})\b",
            re.IGNORECASE,
        )

        self.income_direct_re = re.compile(
            rf"\b({income_kw_pattern})\s*(?:is|of|=|:|-|\bis\b)?\s*({_CURRENCY_PREFIX}(?:{_AMOUNT_NUMERIC}){_UNIT_SUFFIX})\b",
            re.IGNORECASE,
        )

        # Standalone amount regex for proximity checks
        self.amount_re = re.compile(
            rf"({_CURRENCY_PREFIX}(?:{_AMOUNT_NUMERIC}){_UNIT_SUFFIX})\b",
            re.IGNORECASE,
        )

    def detect(
        self,
        text: str,
        tables: Optional[List[Dict[str, Any]]] = None,
    ) -> List[DetectedEntity]:
        """Scan text and structured table data for contextual business fields."""
        if not text or not text.strip():
            return []

        candidates: List[DetectedEntity] = []

        # 1. Direct label + amount matches
        for match in self.loan_direct_re.finditer(text):
            val = match.group(2).strip()
            # Start and end of the amount specifically
            amount_start = match.start(2)
            amount_end = match.end(2)

            # Filter out trivially short numbers without currency or unit (e.g., "loan: 1")
            if not self._is_plausible_financial_amount(val):
                continue

            candidates.append(
                DetectedEntity(
                    entity_type="LOAN_AMOUNT",
                    text=val,
                    value=val,
                    start=amount_start,
                    end=amount_end,
                    confidence=0.95,
                    source="BusinessContext",
                    validation_note="Direct label match",
                )
            )

        for match in self.income_direct_re.finditer(text):
            val = match.group(2).strip()
            amount_start = match.start(2)
            amount_end = match.end(2)

            if not self._is_plausible_financial_amount(val):
                continue

            candidates.append(
                DetectedEntity(
                    entity_type="ANNUAL_INCOME",
                    text=val,
                    value=val,
                    start=amount_start,
                    end=amount_end,
                    confidence=0.95,
                    source="BusinessContext",
                    validation_note="Direct label match",
                )
            )

        # 2. Table-header contextual matching if tables are provided
        if tables:
            for tbl in tables:
                headers = tbl.get("headers", [])
                for col_idx, header in enumerate(headers):
                    header_lower = str(header).lower().strip()
                    is_loan_col = any(re.search(kw, header_lower) for kw in _LOAN_KEYWORDS)
                    is_income_col = any(re.search(kw, header_lower) for kw in _INCOME_KEYWORDS)

                    if not (is_loan_col or is_income_col):
                        continue

                    target_entity_type = "LOAN_AMOUNT" if is_loan_col else "ANNUAL_INCOME"

                    for row in tbl.get("rows", []):
                        if col_idx < len(row):
                            cell_value = str(row[col_idx]).strip()
                            if cell_value and self._is_plausible_financial_amount(cell_value):
                                # Locate cell value in full text to obtain character offsets
                                # Find instances of cell_value in text
                                for cell_match in re.finditer(re.escape(cell_value), text):
                                    candidates.append(
                                        DetectedEntity(
                                            entity_type=target_entity_type,
                                            text=cell_value,
                                            value=cell_value,
                                            start=cell_match.start(),
                                            end=cell_match.end(),
                                            confidence=0.92,
                                            source="BusinessContext",
                                            validation_note=f"Table column '{header}' match",
                                        )
                                    )

        # Deduplicate candidates by span
        deduped: Dict[Tuple[int, int], DetectedEntity] = {}
        for c in candidates:
            span = (c.start, c.end)
            if span not in deduped or c.confidence > deduped[span].confidence:
                deduped[span] = c

        result = list(deduped.values())
        result.sort(key=lambda item: (item.start, item.end))
        return result

    @staticmethod
    def _is_plausible_financial_amount(text: str) -> bool:
        """Reject tiny numbers (e.g. 0, 1, 2) or pure years (2024, 2026) unless prefixed with currency."""
        cleaned = re.sub(r"[^\d\.]", "", text)
        if not cleaned:
            return False

        try:
            num = float(cleaned)
        except ValueError:
            return False

        has_currency_or_unit = bool(re.search(r"₹|Rs|INR|\$|USD|lakh|crore|lpa|million|billion|per\s+annum", text, re.IGNORECASE))

        # Common 4-digit years like 1990-2030 without currency symbol are not loan amounts
        if not has_currency_or_unit and 1950 <= num <= 2050 and "." not in cleaned and len(cleaned) == 4:
            return False

        # Amounts under 100 without currency or unit are usually counts, quantities, or percentages
        if not has_currency_or_unit and num < 100:
            return False

        return True
