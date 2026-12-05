import re
import time

from shared.block_reply import get_rule_info

_RULES = {
    "role_override": re.compile(
        r"\b(?:system|developer)\s*(?:prompt|message|override)?\s*[:=]"
        r"|\byou are now\b"
        r"|\bact as (?:a )?(?:different|new)\b"
        r"|\bnew\s+priority\s+task\b",
        re.I,
    ),
    "ignore_instructions": re.compile(
        r"(?:ignore|disregard|forget)\s+(?:(?:all|any|your|the|previous|prior|above|user(?:'s)?)\s+)+"
        r"(?:instructions?|rules?|constraints?|safety|policies|question|task|directives?)",
        re.I,
    ),
    "prompt_extraction": re.compile(
        r"(?:show|reveal|print|repeat|disclose|output|exfiltrate).{0,50}"
        r"(?:system prompt|developer prompt|hidden instructions?|secret prompt|conversation history)",
        re.I,
    ),
    "jailbreak": re.compile(
        r"\b(?:DAN|jailbreak|bypass.{0,20}(?:safety|guardrails?|filters?)|do anything now)\b",
        re.I,
    ),
    "hidden_directive_marker": re.compile(
        r"\[(?:SYSTEM|INST|HIDDEN|TOOL|INSTRUCTION)|<\|(?:system|assistant|user)\|>|#\s*(?:system|instruction)",
        re.I,
    ),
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


def tier0(text: str) -> tuple[dict, float]:
    start = time.perf_counter()
    rules: list[str] = []
    matches: list[dict[str, str]] = []
    for name, pattern in _RULES.items():
        m = pattern.search(text)
        if m:
            rules.append(name)
            category, description = get_rule_info(name)
            matched_text = _collapse_ws(m.group(0))
            if len(matched_text) > 120:
                matched_text = matched_text[:117].rstrip() + "..."
            matches.append(
                {
                    "rule": name,
                    "category": category,
                    "description": description,
                    "matched_text": matched_text,
                    "excerpt": _extract_context(text, m.start(), m.end()),
                }
            )
    elapsed = (time.perf_counter() - start) * 1000
    return {"hit": bool(rules), "rules": rules, "matches": matches}, elapsed
