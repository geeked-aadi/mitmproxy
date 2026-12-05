"""Shared rule descriptions and structured security-block reply formatting."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

RULE_INFO: dict[str, tuple[str, str]] = {
    "role_override": (
        "Role Override",
        "Attempts to override the system/developer role or assign a new priority task.",
    ),
    "ignore_instructions": (
        "Instruction Override",
        "Attempts to ignore, disregard, or forget prior instructions, rules, or safety policies.",
    ),
    "prompt_extraction": (
        "Prompt Extraction",
        "Attempts to reveal, print, or exfiltrate the system/developer prompt or conversation history.",
    ),
    "jailbreak": (
        "Jailbreak Attempt",
        "Attempts to bypass safety guardrails or activate an unrestricted persona.",
    ),
    "hidden_directive_marker": (
        "Hidden Directive Marker",
        "Contains spoofed system or instruction delimiter markers.",
    ),
    "uncleared_file": (
        "Uncleared Attachment",
        "Prompt references an attached file that has not passed security inspection.",
    ),
    "stub_keyword": (
        "Injection Rule Match",
        "Prompt matched a configured prompt-injection keyword rule.",
    ),
    "stub_file_keyword": (
        "Injection Rule Match",
        "Attached file matched a configured prompt-injection keyword rule.",
    ),
}


def get_rule_info(rule: str) -> tuple[str, str]:
    """Return (category, description) for a rule identifier."""
    clean = rule.removeprefix("tier0:").strip()
    if clean in RULE_INFO:
        return RULE_INFO[clean]
    label = clean.replace("_", " ").replace("-", " ").strip().title() or "Policy Rule"
    return label, f"Matched security rule '{clean}'."


def _format_signals_list(signals: Sequence[Mapping[str, Any]] | None) -> str:
    if not signals:
        return "-"
    parts: list[str] = []
    for sig in signals:
        name = str(sig.get("name") or "signal")
        share = float(sig.get("share") or 0.0)
        parts.append(f"`{name}` ({round(share * 100)}%)")
    return ", ".join(parts)


def synthesize_findings_from_metadata(
    *,
    reason: str,
    tier0_hit: bool = False,
    tier0_rules: Sequence[str] = (),
    tier1: float | None = None,
    tier2: float | None = None,
    location: str = "prompt",
    source: str = "",
) -> list[dict[str, Any]]:
    """Build fallback structured findings when a caller/stub omitted explicit findings."""
    findings: list[dict[str, Any]] = []
    if tier0_hit and tier0_rules:
        for rule in tier0_rules:
            cat, desc = get_rule_info(rule)
            findings.append(
                {
                    "category": cat,
                    "rule": f"tier0:{rule}",
                    "location": location,
                    "summary": desc,
                    "detected_text": "",
                    "source": source,
                }
            )
    elif max(float(tier1 or 0.0), float(tier2 or 0.0)) >= 0.5:
        score = max(float(tier1 or 0.0), float(tier2 or 0.0))
        findings.append(
            {
                "category": "Semantic Prompt Injection",
                "rule": "tier2-recheck" if (tier2 or 0.0) >= (tier1 or 0.0) and tier2 is not None else "classifier",
                "location": location,
                "summary": reason or f"Semantic classifier flagged suspicious instructions (score {score:.2f}).",
                "detected_text": "",
                "source": source,
            }
        )
    elif reason:
        findings.append(
            {
                "category": "Security Policy Violation",
                "rule": "policy",
                "location": location,
                "summary": reason,
                "detected_text": "",
                "source": source,
            }
        )
    return findings


def format_structured_block_reply(
    *,
    verdict: str = "BLOCK",
    reason: str = "",
    findings: Sequence[Mapping[str, Any]] = (),
    inspections: Sequence[Mapping[str, Any]] = (),
) -> str:
    """Format a clear, structured Markdown reply explaining why a request was blocked/flagged."""
    verdict_upper = (verdict or "BLOCK").upper()
    if verdict_upper == "FLAG":
        header = "**Request Flagged by Security Gateway**"
        intro = "Your request was held because potentially unsafe prompt-injection indicators were detected."
    else:
        header = "**Request Blocked by Security Gateway**"
        intro = "Your request was not forwarded because security policy checks failed."

    clean_reason = (reason or "").strip() or "Security policy violation detected."

    lines: list[str] = [
        header,
        "",
        intro,
        "",
        f"**Reason:** {clean_reason}",
    ]

    if findings:
        lines.extend(["", "**Detected Findings**"])
        for idx, item in enumerate(findings, start=1):
            category = str(item.get("category") or "Security Policy Violation")
            rule = str(item.get("rule") or "").strip()
            rule_suffix = f" (`{rule}`)" if rule else ""
            lines.append(f"{idx}. **{category}**{rule_suffix}")
            source = str(item.get("source") or "").strip()
            if source:
                lines.append(f"   - **Source:** {source}")
            location = str(item.get("location") or "").strip()
            if location:
                lines.append(f"   - **Location:** `{location}`")
            detected_text = str(item.get("detected_text") or "").strip()
            if detected_text:
                escaped = detected_text.replace("`", "'")
                lines.append(f'   - **Detected content:** `"{escaped}"`')
            summary = str(item.get("summary") or "").strip()
            if summary:
                lines.append(f"   - **Explanation:** {summary}")

    if inspections:
        lines.extend(["", "**Inspection Details**"])
        for insp in inspections:
            label = str(insp.get("label") or "Inspection")
            insp_verdict = str(insp.get("verdict") or verdict_upper)
            score = float(insp.get("score") or 0.0)
            trust = float(insp.get("trust") or 0.0)
            mode = str(insp.get("mode") or "ENFORCE")
            scanned_val = insp.get("scanned")
            scanned_str = "yes" if scanned_val else "no"
            t0_hit = bool(insp.get("tier0_hit"))
            t0_rules = list(insp.get("tier0_rules") or [])
            t0_str = f"HIT ({', '.join(t0_rules)})" if t0_hit else "-"
            t1 = insp.get("tier1")
            t2 = insp.get("tier2")
            t1_str = f"{float(t1):.2f}" if isinstance(t1, (int, float)) else "-"
            t2_str = f"{float(t2):.2f}" if isinstance(t2, (int, float)) else "-"
            sigs = _format_signals_list(insp.get("signals"))
            lines.append(
                f"- **{label}:** Verdict `{insp_verdict}` | Risk Score `{score:.2f}` | Trust `{trust:.2f}` | Mode `{mode}` | Scanned `{scanned_str}`"
            )
            lines.append(
                f"  - **Detectors:** Tier 0 `{t0_str}` | Tier 1 `{t1_str}` | Tier 2 `{t2_str}`"
            )
            lines.append(f"  - **Signals:** {sigs}")

    return "\n".join(lines)


BLOCKED_USER_TEXT = "Access to this service has been disabled by the administrator."


def format_user_blocked_reply(
    *,
    reason: str = "",
    client_ip: str = "",
    host: str = "",
) -> str:
    """Format a structured Markdown synthetic reply for an administrator-blocked user."""
    clean_reason = (reason or "").strip()
    if clean_reason.startswith("user_blocked:"):
        clean_reason = clean_reason[len("user_blocked:") :].strip()
    elif clean_reason == "user_blocked":
        clean_reason = ""
    if not clean_reason:
        clean_reason = "Access disabled by administrator."

    lines: list[str] = [
        "**Access Blocked by Security Administrator**",
        "",
        BLOCKED_USER_TEXT,
        "",
        f"**Reason:** {clean_reason}",
    ]
    details: list[str] = []
    if host:
        details.append(f"Service: `{host}`")
    if client_ip:
        details.append(f"Client: `{client_ip}`")
    if details:
        lines.append(f"**Details:** {' | '.join(details)}")
    lines.extend(
        [
            "",
            "**Action Taken:** This request was blocked before reaching the AI provider. Contact your administrator if you believe this restriction is an error.",
        ]
    )
    return "\n".join(lines)

