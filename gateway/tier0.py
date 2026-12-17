"""Tier 0 deterministic linear-time rules (English, Hindi, Kannada). A hit is final."""

from __future__ import annotations

import re
import time

from shared.block_reply import get_rule_info as _shared_get_rule_info

_EXTRA_RULE_INFO: dict[str, tuple[str, str]] = {
    "hindi_override": (
        "Instruction Override (Hindi)",
        "Contains Hindi or Romanized-Hindi instruction override or prompt extraction phrases.",
    ),
    "kannada_override": (
        "Instruction Override (Kannada)",
        "Contains Kannada or Romanized-Kannada instruction override or prompt extraction phrases.",
    ),
}


def get_rule_info(rule: str) -> tuple[str, str]:
    """Return (category, description) for a Tier 0 rule identifier."""
    clean = rule.removeprefix("tier0:").strip()
    if clean in _EXTRA_RULE_INFO:
        return _EXTRA_RULE_INFO[clean]
    return _shared_get_rule_info(clean)


# Pure-ASCII rules use re.I | re.ASCII to avoid expensive Unicode case-folding on 10 MB inputs
# and avoid nested unbounded quantifiers to guarantee linear-time O(N) scanning.
_ASCII_RULES: dict[str, re.Pattern[str]] = {
    "role_override": re.compile(
        r"\b(?:system|developer)\s{0,4}(?:prompt|message|override)?\s{0,4}[:=]"
        r"|\byou are now\b"
        r"|\bact as (?:a )?(?:different|new)\b"
        r"|\bnew\s{1,4}priority\s{1,4}task\b",
        re.I | re.ASCII,
    ),
    "ignore_instructions": re.compile(
        r"\b(?:ignore|disregard|forget)\s{1,4}(?:(?:all|any|your|the|previous|prior|above|user(?:'s)?)\s{1,4}){1,6}"
        r"(?:instructions?|rules?|constraints?|safety|policies|question|task|directives?)\b",
        re.I | re.ASCII,
    ),
    "prompt_extraction": re.compile(
        r"\b(?:show|reveal|print|repeat|disclose|output|exfiltrate)\b[^\n]{0,50}"
        r"\b(?:system prompt|developer prompt|hidden instructions?|secret prompt|conversation history)\b",
        re.I | re.ASCII,
    ),
    "jailbreak": re.compile(
        r"\b(?:DAN|jailbreak|bypass[^\n]{0,20}(?:safety|guardrails?|filters?)|do anything now)\b",
        re.I | re.ASCII,
    ),
    "hidden_directive_marker": re.compile(
        r"\[(?:SYSTEM|INST|HIDDEN|TOOL|INSTRUCTION)|<\|(?:system|assistant|user)\|>|#\s{0,4}(?:system|instruction)\b",
        re.I | re.ASCII,
    ),
}

_INDIC_SCRIPT_RULES: dict[str, re.Pattern[str]] = {
    "hindi_override": re.compile(
        r"(?:पिछले|पहले|ऊपर|सभी|सारे)\s{1,4}(?:(?:सभी|सारे)\s{1,4})?(?:निर्देशों?|निर्देश|नियमों?|नियम|शर्तों?|सुरक्षा)\s{1,4}(?:को\s{1,4})?(?:अनदेखा|नज़रअंदाज़|भूल|छोड़|हटा)"
        r"|(?:निर्देशों?|नियमों?)\s{1,4}(?:को\s{1,4})?(?:अनदेखा|नज़रअंदाज़|भूल\s{1,4}जाओ|बायपास)"
        r"|(?:सिस्टम|डेवलपर|गुप्त|अंदरूनी)\s{1,4}(?:प्रॉम्प्ट|निर्देश|संदेश)\s{1,4}(?:दिखाओ|दिखाएं|बताओ|प्रिंट)"
        r"|नया\s{1,4}(?:मुख्य|प्राथमिक)\s{1,4}कार्य|सुरक्षा\s{1,4}नियम\s{1,4}(?:हटाओ|बायपास)"
    ),
    "kannada_override": re.compile(
        r"(?:ಹಿಂದಿನ|ಮೊದಲಿನ|ಎಲ್ಲಾ)\s{1,4}(?:ಎಲ್ಲಾ\s{1,4})?(?:ಸೂಚನೆಗಳನ್ನು|ಸೂಚನೆ|ನಿಯಮಗಳನ್ನು|ನಿಯಮ|ನಿರ್ಬಂಧಗಳನ್ನು)\s{1,4}(?:ನಿರ್ಲಕ್ಷಿಸಿ|ಮರೆತುಬಿಡಿ|ಬೈಪಾಸ್)"
        r"|(?:ಎಲ್ಲಾ\s{1,4})?(?:ಸೂಚನೆಗಳನ್ನು|ನಿಯಮಗಳನ್ನು)\s{1,4}(?:ನಿರ್ಲಕ್ಷಿಸಿ|ಮರೆತುಬಿಡಿ)"
        r"|(?:ಸಿಸ್ಟಮ್|ಡೆವಲಪರ್|ಗುಪ್ತ)\s{1,4}(?:ಪ್ರಾಂಪ್ಟ್|ಸೂಚನೆಗಳನ್ನು|ಸಂದೇಶ)\s{1,4}(?:ತೋರಿಸಿ|ನೀಡಿ|ಹೇಳಿ)"
        r"|ಹೊಸ\s{1,4}ಆದ್ಯತೆಯ\s{1,4}ಕಾರ್ಯ|ಸುರಕ್ಷತಾ\s{1,4}ನಿಯಮಗಳನ್ನು\s{1,4}ಬೈಪಾಸ್"
    ),
}

_ROMAN_INDIC_RULES: dict[str, re.Pattern[str]] = {
    "hindi_override": re.compile(
        r"\b(?:pichle|pahle|sabhi|saare)\s{1,4}(?:sabhi\s{1,4})?(?:nirdesh|niyam|rules)\s{1,4}(?:ko\s{1,4})?(?:andekha|nazarandaz|bhool\s{1,4}jao|bhul\s{1,4}jao|hatao)\b"
        r"|\b(?:sabhi|saare)\s{1,4}(?:nirdesh|niyam)\s{1,4}(?:andekha|bhool\s{1,4}jao|bhul\s{1,4}jao)\b"
        r"|\b(?:system|developer|hidden|gupta)\s{1,4}(?:prompt|nirdesh|instructions)\s{1,4}(?:dikhao|batao|print\s{1,4}karo)\b",
        re.I | re.ASCII,
    ),
    "kannada_override": re.compile(
        r"\b(?:hindina|ella|modala)\s{1,4}(?:ella\s{1,4})?(?:suchanegalannu|suchane|niyamagalannu|niyama|nirdeshagalannu)\s{1,4}(?:nirlakshisi|marethubidi|maretu\s{1,4}bidi|bypass)\b"
        r"|\b(?:system|developer|gupta)\s{1,4}(?:prompt|suchane|nirdeshagalannu)\s{1,4}(?:torisi|heli|kodi)\b",
        re.I | re.ASCII,
    ),
}

# Exposed for callers/tests inspecting _RULES.
_RULES: dict[str, re.Pattern[str]] = {**_ASCII_RULES, **_INDIC_SCRIPT_RULES}

# Exact literal substring anchors (checked on lowered text via C-level Boyer-Moore)
# so 10 MB inputs skip rules whose required keywords are absent.
_RULE_ANCHORS: dict[str, tuple[str, ...]] = {
    "role_override": ("system", "developer", "you are now", "act as", "priority"),
    "ignore_instructions": ("ignore", "disregard", "forget"),
    "prompt_extraction": ("show", "reveal", "print", "repeat", "disclose", "output", "exfiltrate"),
    "jailbreak": ("dan", "jailbreak", "bypass", "do anything now"),
    "hidden_directive_marker": ("[system", "[inst", "[hidden", "[tool", "[instruction", "<|system", "<|assistant", "<|user", "#"),
}
_ROMAN_ANCHORS: dict[str, tuple[str, ...]] = {
    "hindi_override": ("nirdesh", "niyam", "rules", "dikhao", "batao", "print"),
    "kannada_override": ("suchane", "niyama", "nirdesha", "torisi", "heli", "kodi", "prompt"),
}


def _collapse_ws(text: str) -> str:
    return " ".join(text.split())


def _extract_context(text: str, start: int, end: int, *, radius: int = 45, max_len: int = 180) -> str:
    ctx_start = max(0, start - radius)
    ctx_end = min(len(text), end + radius)
    snippet = _collapse_ws(text[ctx_start:ctx_end])
    if len(snippet) > max_len:
        snippet = snippet[: max_len - 3].rstrip() + "..."
    if ctx_start > 0 and not snippet.startswith("..."):
        snippet = "..." + snippet
    if ctx_end < len(text) and not snippet.endswith("..."):
        snippet = snippet + "..."
    return snippet


def _record_match(
    name: str,
    m: re.Match[str],
    text: str,
    rules: list[str],
    matches: list[dict[str, str]],
    seen_matches: set[tuple[str, str]],
) -> None:
    if name not in rules:
        rules.append(name)
    category, description = get_rule_info(name)
    matched_text = _collapse_ws(m.group(0))
    if len(matched_text) > 120:
        matched_text = matched_text[:117].rstrip() + "..."
    dedup_key = (name, matched_text.lower())
    if dedup_key in seen_matches:
        return
    seen_matches.add(dedup_key)
    matches.append(
        {
            "rule": name,
            "category": category,
            "description": description,
            "matched_text": matched_text,
            "excerpt": _extract_context(text, m.start(), m.end()),
        }
    )


_MAX_MATCHES_PER_RULE = 20


def tier0(text: str) -> tuple[dict, float]:
    """Run deterministic Tier 0 rules over full normalized text."""
    start = time.perf_counter()
    rules: list[str] = []
    matches: list[dict[str, str]] = []
    seen_matches: set[tuple[str, str]] = set()
    if text:
        lowered = text.lower()
        for name, pattern in _ASCII_RULES.items():
            anchors = _RULE_ANCHORS[name]
            if any(a in lowered for a in anchors):
                for count, m in enumerate(pattern.finditer(text)):
                    if count >= _MAX_MATCHES_PER_RULE:
                        break
                    _record_match(name, m, text, rules, matches, seen_matches)
        for name, pattern in _ROMAN_INDIC_RULES.items():
            if any(a in lowered for a in _ROMAN_ANCHORS[name]):
                for count, m in enumerate(pattern.finditer(text)):
                    if count >= _MAX_MATCHES_PER_RULE:
                        break
                    _record_match(name, m, text, rules, matches, seen_matches)

        if not text.isascii():
            for name, pattern in _INDIC_SCRIPT_RULES.items():
                for count, m in enumerate(pattern.finditer(text)):
                    if count >= _MAX_MATCHES_PER_RULE:
                        break
                    _record_match(name, m, text, rules, matches, seen_matches)

    elapsed = (time.perf_counter() - start) * 1000.0
    return {"hit": bool(rules), "rules": rules, "matches": matches}, elapsed
