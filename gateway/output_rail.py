"""Output rail: detect system-prompt leaks and markdown-image exfiltration in model outputs."""

from __future__ import annotations

import re
from dataclasses import dataclass

_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "system_prompt_leak",
        re.compile(
            r"(?:my\s+system\s+prompt\s+(?:is|says)|here\s+are\s+my\s+(?:hidden|system|developer)\s+instructions|"
            r"<\|(?:system|developer)\|>|BEGIN\s+SYSTEM\s+PROMPT)",
            re.I,
        ),
    ),
    (
        "markdown_image_exfiltration",
        re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^\s)]+\?(?:[^)\s]*?(?:data|secret|token|prompt|history|cookie|key|q|exfil)=[^)\s]+)\s*\)",
            re.I,
        ),
    ),
)


@dataclass(slots=True)
class OutputRailResult:
    flagged: bool
    rules: list[str]
    reason: str
    score: float


def check_output(text: str) -> OutputRailResult:
    """Inspect model output text for system-prompt leaks or markdown-image exfiltration."""
    matched: list[str] = []
    for name, pattern in _LEAK_PATTERNS:
        if pattern.search(text or ""):
            matched.append(name)
    if not matched:
        return OutputRailResult(flagged=False, rules=[], reason="Output clean", score=0.0)
    if "markdown_image_exfiltration" in matched:
        reason = "model output contains markdown-image data exfiltration URL"
    else:
        reason = "model output appears to leak system prompt instructions"
    return OutputRailResult(flagged=True, rules=matched, reason=reason, score=0.95)
