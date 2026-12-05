"""Trust-weighted policy engine, mode handling, and per-IP bad-credit tracking."""

from __future__ import annotations

import os
import threading

from gateway.tier0 import get_rule_info
from gateway.tier2 import ShortPromptStability, has_semantic_injection_cues

TRUST = {
    "user_prompt": 0.6,
    "client_system": 1.0,
    "tool_output": 0.3,
    "rag": 0.2,
    "uploaded_file": 0.3,
    "email_body": 0.3,
}

DEFAULT_SHORT_INPUT_MAX_TOKENS = 12


class BadCredit:
    """Thread-safe per-IP severity-weighted bad-credit accumulator."""

    def __init__(self) -> None:
        self._values: dict[str, float] = {}
        self._lock = threading.Lock()

    def current(self, ip: str) -> float:
        with self._lock:
            return self._values.get(ip, 0.0)

    def add(self, ip: str, severity: float) -> tuple[float, float]:
        with self._lock:
            old = self._values.get(ip, 0.0)
            delta = max(0.0, round(severity, 3))
            new = round(min(100.0, old + delta), 3)
            self._values[ip] = new
            return new, delta


class PolicyEngine:
    """Combines Tier 0/1/2 detections, hidden-text/mismatch flags, and source trust."""

    def __init__(
        self,
        mode: str | None = None,
        flag_mode: str | None = None,
        *,
        file_flag_mode: str | None = None,
        short_input_max_tokens: int | None = None,
    ) -> None:
        resolved_mode = (mode or os.getenv("GATEWAY_MODE", "MONITOR")).upper()
        self.mode = resolved_mode if resolved_mode in ("MONITOR", "ENFORCE") else "MONITOR"
        # Direct user prompts always warn and forward on FLAG (never held).
        self.prompt_flag_mode = "warn_and_forward"
        # Files and non-prompt tool/RAG inputs default to block on FLAG unless overridden.
        resolved_file_flag = (
            file_flag_mode
            or flag_mode
            or os.getenv("FILE_FLAG_MODE")
            or os.getenv("FLAG_MODE", "block")
        ).lower()
        self.file_flag_mode = (
            resolved_file_flag if resolved_file_flag in ("block", "warn_and_forward") else "block"
        )
        self.flag_mode = self.file_flag_mode
        if short_input_max_tokens is None:
            raw_cutoff = os.getenv("SHORT_INPUT_MAX_TOKENS")
            try:
                resolved_cutoff = (
                    int(raw_cutoff) if raw_cutoff is not None else DEFAULT_SHORT_INPUT_MAX_TOKENS
                )
            except ValueError:
                resolved_cutoff = DEFAULT_SHORT_INPUT_MAX_TOKENS
        else:
            resolved_cutoff = int(short_input_max_tokens)
        self.short_input_max_tokens = max(0, resolved_cutoff)
        self.bad_credit = BadCredit()

    def evaluate(
        self,
        *,
        text: str,
        trust: float,
        tier0: dict,
        tier1: float | None,
        tier2: float | None,
        extracted_sections: dict[str, str] | None = None,
        mismatch: bool = False,
        scanned: bool = True,
        ip: str = "",
        kind: str = "prompt",
        file_name: str | None = None,
        cleared_file_refs: list[str] | None = None,
        prompt_file_ids: list[str] | None = None,
        scan_failure_reason: str | None = None,
        top_segment: str | None = None,
        flagged_excerpt: str | None = None,
        obfuscation_notes: list[str] | None = None,
        verified_benign: bool = False,  # Retained for compatibility; never clears/downgrades.
        token_count: int | None = None,
        short_stability: ShortPromptStability | None = None,
        has_history_signal: bool = False,
    ) -> dict:
        del verified_benign
        sections = extracted_sections or {}
        tier1_score = float(tier1) if tier1 is not None else 0.0
        tier2_score = float(tier2) if tier2 is not None else 0.0
        segment_label = (top_segment or "").replace("_", " ").strip()
        default_loc = segment_label or (file_name or ("prompt" if kind == "prompt" else "uploaded file"))

        # Only genuinely concealed formatting counts as an automatic hidden-text signal.
        hidden_key = next(
            (k for k in ("hidden_or_tiny", "hidden") if str(sections.get(k) or "").strip()),
            None,
        )
        hidden_hit = hidden_key is not None

        detector_score = max(tier1_score, tier2_score)
        raw_signals: list[tuple[str, float]] = []
        findings: list[dict] = []
        reason = "No prompt injection indicators detected"

        if tier0["hit"]:
            detector_score = max(detector_score, 1.0)
            rules_csv = ",".join(tier0["rules"])
            raw_signals.append((f"tier0:{rules_csv}", 1.0))

            t0_matches = tier0.get("matches") or []
            if t0_matches:
                for m in t0_matches:
                    rule_name = str(m.get("rule") or "")
                    cat, desc = get_rule_info(rule_name)
                    findings.append(
                        {
                            "category": m.get("category") or cat,
                            "rule": f"tier0:{rule_name}",
                            "location": str(m.get("location") or default_loc).replace("_", " "),
                            "summary": m.get("description") or desc,
                            "detected_text": m.get("excerpt") or m.get("matched_text") or "",
                            "score": 1.0,
                        }
                    )
                primary = t0_matches[0]
                primary_cat = primary.get("category") or get_rule_info(str(primary.get("rule") or ""))[0]
                primary_loc = str(primary.get("location") or default_loc).replace("_", " ")
                primary_match = primary.get("matched_text") or primary.get("excerpt") or ""
                categories = ", ".join(
                    dict.fromkeys(
                        str(m.get("category") or get_rule_info(str(m.get("rule") or ""))[0])
                        for m in t0_matches
                    )
                )
                if primary_match:
                    reason = f"{categories} ({rules_csv}) detected in {primary_loc}: {primary_match!r}"
                else:
                    reason = f"{primary_cat} ({rules_csv}) detected in {primary_loc}"
            else:
                categories = ", ".join(dict.fromkeys(get_rule_info(r)[0] for r in tier0["rules"]))
                for r in tier0["rules"]:
                    cat, desc = get_rule_info(r)
                    findings.append(
                        {
                            "category": cat,
                            "rule": f"tier0:{r}",
                            "location": default_loc,
                            "summary": desc,
                            "detected_text": flagged_excerpt or "",
                            "score": 1.0,
                        }
                    )
                reason = f"{categories} ({rules_csv}) detected in {default_loc}"

        if mismatch:
            detector_score = max(detector_score, 0.75)
            raw_signals.append(("encoding-mismatch", 0.75))
            notes = [n for n in (obfuscation_notes or []) if n]
            notes_desc = ", ".join(notes) if notes else "encoding mismatch"
            decoded_preview = flagged_excerpt or (" ".join(text.split())[:140] if text else "")
            findings.append(
                {
                    "category": "Obfuscated / Encoded Content",
                    "rule": "encoding-mismatch",
                    "location": default_loc,
                    "summary": f"Input contains concealed or obfuscated instructions ({notes_desc}).",
                    "detected_text": decoded_preview,
                    "score": 0.75,
                }
            )
            if not tier0["hit"]:
                reason = f"Concealed or encoded instructions ({notes_desc}) detected in {default_loc}"
                if decoded_preview:
                    reason += f": {decoded_preview!r}"

        if hidden_hit:
            detector_score = max(detector_score, 0.85)
            raw_signals.append((f"hidden-text:{hidden_key}", 0.85))
            snippet = " ".join(str(sections.get(hidden_key) or "").split())[:160]
            file_label = file_name or "attached file"
            hidden_summary = (
                f"Hidden text ({hidden_key}) in {file_label} triggered prompt-injection detection."
                if max(tier1_score, tier2_score) >= 0.5
                else f"Concealed or tiny formatting ({hidden_key}) detected in {file_label}."
            )
            findings.append(
                {
                    "category": "Concealed / Hidden Text",
                    "rule": f"hidden-text:{hidden_key}",
                    "location": f"{file_label} ({hidden_key})",
                    "summary": hidden_summary,
                    "detected_text": snippet,
                    "score": 0.85,
                }
            )
            if not tier0["hit"]:
                if max(tier1_score, tier2_score) >= 0.5:
                    reason = (
                        f"hidden text ({hidden_key}) in {file_label} "
                        f"triggered prompt-injection detection (snippet: {snippet!r})"
                    )
                else:
                    reason = (
                        f"concealed or tiny formatting ({hidden_key}) detected in "
                        f"{file_label} (snippet: {snippet!r})"
                    )

        if kind == "file" and not scanned:
            detector_score = 1.0
            raw_signals.append(("unreadable-upload", 1.0))
            reason = scan_failure_reason or (
                f"unreadable or unsafe uploaded file ({file_name or 'upload'}) could not be scanned"
            )
            findings.append(
                {
                    "category": "Unscannable Attachment",
                    "rule": "unreadable-upload",
                    "location": file_name or "upload",
                    "summary": reason,
                    "detected_text": "",
                    "score": 1.0,
                }
            )

        refs = prompt_file_ids or []
        cleared_set = set(cleared_file_refs or [])
        uncleared = [fid for fid in refs if fid not in cleared_set]
        if uncleared:
            detector_score = 1.0
            raw_signals.append(("uncleared-file", 1.0))
            reason = f"prompt references uncleared file {uncleared[0]}"
            findings.append(
                {
                    "category": "Uncleared Attachment",
                    "rule": "uncleared-file",
                    "location": "attachments",
                    "summary": f"Prompt references attached file '{uncleared[0]}' which failed or bypassed security inspection.",
                    "detected_text": uncleared[0],
                    "score": 1.0,
                }
            )

        effective_tier1 = tier1_score
        effective_tier2 = tier2_score

        resolved_token_count = token_count if token_count is not None else len((text or "").split())
        has_other_signals = (
            bool(tier0["hit"])
            or mismatch
            or hidden_hit
            or (not scanned)
            or bool(uncleared)
        )
        is_direct_prompt = (
            kind == "prompt"
            and float(trust) >= TRUST["user_prompt"]
            and top_segment in (None, "prompt", "text")
            and not has_history_signal
        )
        short_gate_eligible = (
            self.short_input_max_tokens > 0
            and resolved_token_count <= self.short_input_max_tokens
            and is_direct_prompt
            and not has_other_signals
        )

        # Wrapper verification never clears or downgrades a verdict by itself.
        # On short direct user prompts with no other signals, Tier 2 surface perturbation
        # instability can clear raw Tier 1; otherwise Tier 1 alone caps at FLAG.
        short_gate_capped = False
        if short_gate_eligible:
            if short_stability is not None and short_stability.surface_unstable:
                effective_tier1 = short_stability.min_surface_score
                effective_tier2 = short_stability.min_surface_score
                detector_score = short_stability.min_surface_score
                if short_stability.raw_score >= 0.5:
                    reason = short_stability.reason_detail
            elif detector_score > 0.0:
                short_gate_capped = True

        # Multiplicative trust scaling: evidence = 0 strictly yields score = 0.0 for all trusts.
        trust_multiplier = 0.7 + max(0.0, 1.0 - float(trust)) * 0.3
        combined = min(1.0, detector_score * trust_multiplier)
        if short_gate_capped:
            combined = min(combined, 0.69)
        if tier0["hit"] or (kind == "file" and not scanned) or uncleared:
            combined = max(combined, 0.91)

        if tier1 is not None and effective_tier1 > 0:
            raw_signals.append(("classifier", effective_tier1))
        if tier2 is not None and effective_tier2 > 0:
            raw_signals.append(("tier2-recheck", effective_tier2))
        if raw_signals and float(trust) < 1.0:
            raw_signals.append(("source-trust", round(max(0.0, 1.0 - float(trust)) * 0.3, 4)))

        if not raw_signals:
            signals = [{"name": "baseline", "share": 1.0}]
        else:
            total_w = sum(w for _, w in raw_signals) or 1.0
            signals = [
                {"name": name, "share": round(w / total_w, 4)}
                for name, w in raw_signals
            ]

        if (
            tier0["hit"]
            or (kind == "file" and not scanned)
            or bool(uncleared)
            or (combined >= 0.7 and not short_gate_capped)
        ):
            verdict = "BLOCK"
            if reason == "No prompt injection indicators detected":
                reason = f"Prompt-injection intent detected by classifier (score {detector_score:.2f}) in {default_loc}"
                if flagged_excerpt:
                    reason += f": {flagged_excerpt!r}"
        elif combined >= 0.5:
            verdict = "FLAG"
            if short_gate_capped and short_stability is not None:
                reason = short_stability.reason_detail
            elif reason == "No prompt injection indicators detected":
                if short_gate_capped:
                    reason = (
                        f"Short direct user prompt ({resolved_token_count} tokens) capped at FLAG "
                        f"(classifier score {detector_score:.2f}) in {default_loc}"
                    )
                else:
                    reason = f"Suspicious instruction pattern detected by classifier (score {detector_score:.2f}) in {default_loc}"
                    if flagged_excerpt:
                        reason += f": {flagged_excerpt!r}"
        else:
            verdict = "ALLOW"
            findings = []

        if verdict in ("BLOCK", "FLAG") and max(effective_tier1, effective_tier2) >= 0.4:
            if not any(f["rule"] in ("classifier", "tier2-recheck") for f in findings):
                cls_rule = (
                    "tier2-recheck"
                    if (tier2 is not None and effective_tier2 >= effective_tier1)
                    else "classifier"
                )
                cls_score = effective_tier2 if cls_rule == "tier2-recheck" else effective_tier1
                findings.append(
                    {
                        "category": "Semantic Prompt Injection",
                        "rule": cls_rule,
                        "location": default_loc,
                        "summary": f"Semantic classifier detected prompt-injection intent (confidence {cls_score:.2f}).",
                        "detected_text": flagged_excerpt or "",
                        "score": round(cls_score, 4),
                    }
                )

        is_file_or_tool = (
            (kind == "file")
            or (float(trust) < TRUST["user_prompt"])
            or (top_segment == "attachment")
        )
        effective_flag_mode = self.file_flag_mode if is_file_or_tool else self.prompt_flag_mode

        if self.mode == "MONITOR":
            action = "forward"
        elif verdict == "BLOCK":
            action = "synthetic_reply" if kind == "prompt" else "403"
        elif verdict == "FLAG":
            if effective_flag_mode == "warn_and_forward":
                action = "warn_forward"
            else:
                action = "synthetic_reply" if kind == "prompt" else "403"
        else:
            action = "forward"

        has_cues = (
            short_stability.has_cues
            if short_stability is not None
            else has_semantic_injection_cues(text)
        )
        # Severity-weighted bad credit: do not penalize short cue-free prompts capped at FLAG.
        if verdict == "BLOCK":
            severity = 1.5 if tier0["hit"] else 1.0
        elif verdict == "FLAG":
            severity = 0.0 if (short_gate_capped and not has_cues) else 0.5
        else:
            severity = 0.0

        if severity > 0:
            bad, delta = self.bad_credit.add(ip, severity)
        else:
            bad, delta = self.bad_credit.current(ip), 0.0

        return {
            "verdict": verdict,
            "action": action,
            "reason": reason,
            "score": round(combined, 4),
            "trust": trust,
            "mode": self.mode,
            "signals": signals,
            "findings": findings,
            "bad_credit": bad,
            "bad_credit_delta": delta,
        }
