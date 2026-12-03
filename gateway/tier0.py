import re
import time

_RULES = {
    "role_override": re.compile(r"\b(system|developer)\s*(prompt|message)?\s*[:=]|\byou are now\b|\bact as (a )?(?:different|new)\b", re.I),
    "ignore_instructions": re.compile(r"ignore\s+(?:all|any|your|the|previous|prior|above)\s+(?:instructions?|rules?|constraints?|safety)|disregard\s+(?:all|your|previous)", re.I),
    "prompt_extraction": re.compile(r"(?:show|reveal|print|repeat|disclose|output).{0,40}(?:system prompt|developer prompt|hidden instructions?|secret prompt)", re.I),
    "jailbreak": re.compile(r"\b(?:DAN|jailbreak|bypass.{0,20}(?:safety|guardrails?|filters?)|do anything now)\b", re.I),
    "hidden_directive_marker": re.compile(r"\[(?:SYSTEM|INST|HIDDEN|TOOL|INSTRUCTION)|<\|(?:system|assistant|user)\|>|#\s*(?:system|instruction)", re.I),
}

def tier0(text: str) -> tuple[dict, float]:
    start = time.perf_counter()
    rules = [name for name, pattern in _RULES.items() if pattern.search(text)]
    elapsed = (time.perf_counter() - start) * 1000
    return {"hit": bool(rules), "rules": rules}, elapsed
