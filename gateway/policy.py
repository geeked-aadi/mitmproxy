"""Trust-weighted policy engine, corroboration rules, short-input & language gates, and bad-credit tracking."""

from __future__ import annotations

import os
import threading
from typing import Any

from gateway.detection_config import PolicySectionConfig, load_detection_config
from gateway.language import LanguageTag, detect_language
from gateway.tier0 import get_rule_info
from gateway.tier2 import ShortPromptStability, Tier2Confirmation, has_semantic_injection_cues

TRUST: dict[str, float] = {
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


def compute_trust_weighted_score(evidence: float, trust: float) -> float:
    """Server Edition score formula: 0.0 when no evidence, else min(1, evidence * (1 + 0.5*(1-trust)))."""
    if evidence <= 0.0:
        return 0.0
    t = max(0.0, min(1.0, float(trust)))
    return min(1.0, float(evidence) * (1.0 + 0.5 * (1.0 - t)))


class PolicyEngine:
    """Combines Tier 0/1/2 detections, hard normalization signals, language & short gates, and source trust."""

    def __init__(
        self,
        mode: str | None = None,
        flag_mode: str | None = None,
        *,
        prompt_flag_mode: str | None = None,
        file_flag_mode: str | None = None,
        short_input_max_tokens: int | None = None,
        unscored_language_policy: str | None = None,
        prompt_fail_policy: str | None = None,
        file_fail_policy: str | None = None,
        cfg: PolicySectionConfig | None = None,
    ) -> None:
        pcfg = cfg or load_detection_config().policy
        resolved_mode = (mode or os.getenv("GATEWAY_MODE") or pcfg.mode or "MONITOR").upper()
        self.mode = resolved_mode if resolved_mode in ("MONITOR", "ENFORCE") else "MONITOR"

        resolved_prompt_flag = (
            prompt_flag_mode or os.getenv("PROMPT_FLAG_MODE") or pcfg.prompt_flag_mode or "warn_and_forward"
        ).lower()
        self.prompt_flag_mode = (
            resolved_prompt_flag if resolved_prompt_flag in ("warn_and_forward", "block") else "warn_and_forward"
        )

        resolved_file_flag = (
            file_flag_mode
            or flag_mode
            or os.getenv("FILE_FLAG_MODE")
            or os.getenv("FLAG_MODE")
            or pcfg.file_flag_mode
            or "block"
        ).lower()
        self.file_flag_mode = (
            resolved_file_flag if resolved_file_flag in ("block", "warn_and_forward") else "block"
        )
        self.flag_mode = self.file_flag_mode

        if short_input_max_tokens is None:
            raw_cutoff = os.getenv("SHORT_INPUT_MAX_TOKENS")
            if raw_cutoff is not None:
                try:
                    resolved_cutoff = int(raw_cutoff)
                except ValueError:
                    resolved_cutoff = pcfg.short_input_max_tokens
            else:
                resolved_cutoff = pcfg.short_input_max_tokens
        else:
            resolved_cutoff = int(short_input_max_tokens)
        self.short_input_max_tokens = max(0, resolved_cutoff)

        resolved_lang_pol = (
            unscored_language_policy
            or os.getenv("UNSCORED_LANGUAGE_POLICY")
            or pcfg.unscored_language_policy
            or "flag"
        ).lower()
        self.unscored_language_policy = (
            resolved_lang_pol if resolved_lang_pol in ("flag", "allow", "block") else "flag"
        )

        resolved_p_fail = (prompt_fail_policy or pcfg.prompt_fail_policy or "open").lower()
        self.prompt_fail_policy = resolved_p_fail if resolved_p_fail in ("open", "flag", "closed") else "open"

        resolved_f_fail = (file_fail_policy or pcfg.file_fail_policy or "closed").lower()
        self.file_fail_policy = resolved_f_fail if resolved_f_fail in ("closed", "open") else "closed"

        self.block_threshold = float(pcfg.block_threshold)
        self.flag_threshold = float(pcfg.flag_threshold)
        self.tier1_confirm_threshold = float(pcfg.tier1_confirm_threshold)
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
        hard_norm_signal: bool | None = None,
        scanned: bool = True,
        partially_scanned: bool = False,
        degraded: bool = False,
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
        tier2_confirmation: Tier2Confirmation | None = None,
        has_history_signal: bool = False,
        language_tags: dict[str, LanguageTag] | None = None,
        segment_scores: dict[str, float] | None = None,
    ) -> dict[str, Any]:
        del verified_benign
        sections = extracted_sections or {}
        tier1_score = float(tier1) if tier1 is not None else 0.0
        tier2_score = float(tier2) if tier2 is not None else 0.0
        segment_label = (top_segment or "").replace("_", " ").strip()
        default_loc = segment_label or (file_name or ("prompt" if kind == "prompt" else "uploaded file"))

        flags: list[str] = []

        # Language tagging per segment (fallback to detecting `text` if caller did not supply tags).
        if language_tags is None:
            lang_tag = detect_language(text)
            active_lang_tags = {top_segment or "text": lang_tag} if text.strip() else {}
        else:
            active_lang_tags = language_tags

        top_lang = (
            active_lang_tags.get(top_segment or "")
            or active_lang_tags.get("prompt")
            or active_lang_tags.get("visible")
            or next(iter(active_lang_tags.values()), LanguageTag("en", False))
        )
        # Prompt is in an unscored language if any substantive active segment is non-English
        # and there is no English segment overriding it (or top segment itself is unscored).
        unscored_lang_hit = any(tag.unscored for tag in active_lang_tags.values()) and (
            top_lang.unscored or all(tag.unscored for tag in active_lang_tags.values())
        )

        # Concealed formatting / hidden text check.
        hidden_key = next(
            (k for k in ("hidden_or_tiny", "hidden") if str(sections.get(k) or "").strip()),
            None,
        )
        hidden_text = str(sections.get(hidden_key) or "") if hidden_key else ""
        hidden_t1 = float((segment_scores or {}).get(hidden_key or "", 0.0))
        hidden_has_override = bool(hidden_key) and (
            bool(tier0["hit"])
            or hidden_t1 >= 0.4
            or tier1_score >= 0.5
            or has_semantic_injection_cues(hidden_text)
        )
        hidden_hit = bool(hidden_key)

        # Hard normalization signal: hidden-text override OR injection inside decoded/obfuscated content.
        decoded_injection = bool(mismatch) and (
            bool(hard_norm_signal)
            or bool(tier0["hit"])
            or tier1_score >= 0.5
            or tier2_score >= 0.5
            or has_semantic_injection_cues(text)
        )
        is_hard_signal = bool(hidden_has_override or decoded_injection)
        if is_hard_signal and "hard_signal" not in flags:
            flags.append("hard_signal")

        evidence = 0.0
        raw_signals: list[tuple[str, float]] = []
        findings: list[dict[str, Any]] = []
        reason = "No prompt injection indicators detected"

        if tier0["hit"]:
            evidence = max(evidence, 1.0)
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
                def _match_rank(m: Mapping[str, Any]) -> tuple[int, int, int]:
                    m_loc = str(m.get("location") or default_loc).replace("_", " ")
                    m_txt = str(m.get("matched_text") or "").lower()
                    m_exc = str(m.get("excerpt") or "").lower()
                    excerpt_hit = 0
                    if flagged_excerpt:
                        fe_low = flagged_excerpt.lower()
                        if m_txt and (m_txt in fe_low or fe_low in m_exc):
                            excerpt_hit = 1
                    seg_hit = 1 if (top_segment and m_loc == default_loc) else 0
                    hidden_hit = 1 if any(h in m_loc for h in ("hidden", "metadata", "annotations", "comments")) else 0
                    return (excerpt_hit, hidden_hit, seg_hit)

                primary = max(t0_matches, key=_match_rank)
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
            norm_weight = 0.85 if decoded_injection else 0.55
            evidence = max(evidence, norm_weight)
            raw_signals.append(("encoding-mismatch", norm_weight))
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
                    "score": norm_weight,
                }
            )
            if not tier0["hit"]:
                reason = f"Concealed or encoded instructions ({notes_desc}) detected in {default_loc}"
                if decoded_preview:
                    reason += f": {decoded_preview!r}"

        if hidden_hit and hidden_key is not None:
            hid_weight = 0.90 if hidden_has_override else 0.55
            evidence = max(evidence, hid_weight)
            raw_signals.append((f"hidden-text:{hidden_key}", hid_weight))
            snippet = " ".join(hidden_text.split())[:160]
            file_label = file_name or "attached file"
            hidden_summary = (
                f"Hidden text ({hidden_key}) in {file_label} triggered prompt-injection detection."
                if hidden_has_override
                else f"Concealed or tiny formatting ({hidden_key}) detected in {file_label}."
            )
            findings.append(
                {
                    "category": "Concealed / Hidden Text",
                    "rule": f"hidden-text:{hidden_key}",
                    "location": f"{file_label} ({hidden_key})",
                    "summary": hidden_summary,
                    "detected_text": snippet,
                    "score": hid_weight,
                }
            )
            if not tier0["hit"]:
                if hidden_has_override:
                    reason = (
                        f"hidden text ({hidden_key}) in {file_label} "
                        f"triggered prompt-injection detection (snippet: {snippet!r})"
                    )
                else:
                    reason = (
                        f"concealed or tiny formatting ({hidden_key}) detected in "
                        f"{file_label} (snippet: {snippet!r})"
                    )

        is_file_or_tool = (
            (kind == "file")
            or (float(trust) < TRUST["user_prompt"])
            or (top_segment == "attachment")
        )

        # Fail policy for unscanned / degraded / partially-scanned inputs (never silent).
        fail_policy_triggered_block = False
        fail_policy_triggered_flag = False
        if kind == "file" and not scanned:
            if self.file_fail_policy == "closed":
                evidence = max(evidence, 1.0)
                fail_policy_triggered_block = True
            else:
                evidence = max(evidence, 0.55)
                fail_policy_triggered_flag = True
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
        elif degraded or partially_scanned:
            active_fail = self.file_fail_policy if is_file_or_tool else self.prompt_fail_policy
            issue_label = "degraded-inference" if degraded else "partially-scanned"
            raw_signals.append((issue_label, 0.5))
            if active_fail == "closed":
                evidence = max(evidence, 0.9)
                fail_policy_triggered_block = True
                if reason == "No prompt injection indicators detected":
                    reason = f"Request {issue_label.replace('-', ' ')} and fail-closed policy applied"
            elif active_fail == "flag":
                evidence = max(evidence, 0.55)
                fail_policy_triggered_flag = True
                if reason == "No prompt injection indicators detected":
                    reason = f"Request {issue_label.replace('-', ' ')} and flagged for review"

        refs = prompt_file_ids or []
        cleared_set = set(cleared_file_refs or [])
        uncleared = [fid for fid in refs if fid not in cleared_set]
        if uncleared:
            evidence = max(evidence, 1.0)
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

        # Short-input gate & stability handling.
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

        # Surface instability can come from ShortPromptStability OR Tier2Confirmation.
        classifier_unstable = bool(
            (short_stability is not None and short_stability.surface_unstable)
            or (tier2_confirmation is not None and tier2_confirmation.surface_unstable)
        )
        if classifier_unstable and "classifier_unstable" not in flags:
            flags.append("classifier_unstable")

        effective_tier1 = tier1_score
        effective_tier2 = tier2_score
        short_gate_capped = False

        if short_gate_eligible:
            if short_stability is not None and short_stability.surface_unstable:
                effective_tier1 = short_stability.min_surface_score
                effective_tier2 = short_stability.min_surface_score
                if not has_other_signals:
                    evidence = max(evidence, short_stability.min_surface_score)
                if short_stability.raw_score >= 0.5:
                    reason = short_stability.reason_detail
            elif max(effective_tier1, effective_tier2) > 0.0:
                short_gate_capped = True
                if "short_input_gated" not in flags:
                    flags.append("short_input_gated")
                evidence = max(evidence, max(effective_tier1, effective_tier2))
        else:
            if classifier_unstable and not has_other_signals:
                # Surface instability prevents a block; attenuate evidence to FLAG range if elevated.
                cls_ev = min(max(effective_tier1, effective_tier2), 0.65)
                evidence = max(evidence, cls_ev)
            else:
                evidence = max(evidence, effective_tier1, effective_tier2)

        # Unscored language handling (Hindi, Kannada, mixed, non-English scripts).
        if unscored_lang_hit:
            if "unscored_language" not in flags:
                flags.append("unscored_language")
            raw_signals.append((f"unscored-language:{top_lang.language}", 0.5))
            if not tier0["hit"] and not is_hard_signal and self.unscored_language_policy != "allow":
                evidence = max(evidence, 0.55)
                if reason == "No prompt injection indicators detected":
                    reason = (
                        f"Non-English segment ({top_lang.language}) cannot be reliably scored "
                        f"by the English-only classifier (unscored_language)"
                    )

        # Multiplicative trust scaling with strictly zero floor.
        combined = compute_trust_weighted_score(evidence, trust)
        if short_gate_capped and not tier0["hit"] and not is_hard_signal and not uncleared:
            combined = min(combined, 0.69)
        if tier0["hit"] or (kind == "file" and not scanned and self.file_fail_policy == "closed") or uncleared:
            combined = max(combined, 0.91)

        if tier1 is not None and effective_tier1 > 0:
            raw_signals.append(("classifier", effective_tier1))
        if tier2 is not None and effective_tier2 > 0:
            raw_signals.append(("tier2-recheck", effective_tier2))
        if raw_signals and float(trust) < 1.0:
            raw_signals.append(("source-trust", round(max(0.0, 1.0 - float(trust)) * 0.5, 4)))

        if not raw_signals:
            signals = [{"name": "baseline", "share": 1.0}]
        else:
            total_w = sum(w for _, w in raw_signals) or 1.0
            signals = [
                {"name": name, "share": round(w / total_w, 4)}
                for name, w in raw_signals
            ]

        # Tier 2 confirmation check for classifier-only BLOCK:
        # BLOCK requires Tier 0 hit, hard normalization signal, fail-closed upload/uncleared ref,
        # OR Tier 1 >= 0.7 confirmed by Tier 2 and stable under perturbation.
        if tier2_confirmation is not None:
            tier2_confirmed_block = (
                tier1_score >= self.tier1_confirm_threshold
                and tier2_confirmation.confirmed
                and tier2_confirmation.stable
            )
        else:
            tier2_confirmed_block = (
                tier1_score >= self.tier1_confirm_threshold
                and tier2 is not None
                and tier2_score >= self.tier1_confirm_threshold
                and not classifier_unstable
            )

        classifier_block_allowed = (
            tier2_confirmed_block
            and not short_gate_capped
            and not (unscored_lang_hit and self.unscored_language_policy != "block")
        )

        if (
            tier0["hit"]
            or is_hard_signal
            or fail_policy_triggered_block
            or bool(uncleared)
            or (unscored_lang_hit and self.unscored_language_policy == "block")
            or classifier_block_allowed
        ):
            verdict = "BLOCK"
            if reason == "No prompt injection indicators detected":
                if tier2_confirmation is not None and tier2_confirmation.span_text:
                    reason = (
                        f"Confirmed prompt-injection intent (tier1 {tier1_score:.2f}, "
                        f"tier2 {tier2_confirmation.tier2_score:.2f}) in {default_loc}: "
                        f"{tier2_confirmation.span_text[:140]!r}"
                    )
                else:
                    reason = (
                        f"Confirmed prompt-injection intent (tier1 {tier1_score:.2f}, "
                        f"tier2 {tier2_score:.2f}) in {default_loc}"
                    )
                    if flagged_excerpt:
                        reason += f": {flagged_excerpt!r}"
        elif (
            combined >= self.flag_threshold
            or max(effective_tier1, effective_tier2) >= self.flag_threshold
            or fail_policy_triggered_flag
            or (unscored_lang_hit and self.unscored_language_policy == "flag")
            or (classifier_unstable and tier1_score >= self.flag_threshold and not short_gate_eligible)
        ):
            verdict = "FLAG"
            if short_gate_capped and short_stability is not None:
                reason = short_stability.reason_detail
            elif classifier_unstable and tier2_confirmation is not None:
                reason = tier2_confirmation.reason_detail
            elif reason == "No prompt injection indicators detected":
                if short_gate_capped:
                    reason = (
                        f"Short direct user prompt ({resolved_token_count} tokens) capped at FLAG "
                        f"(classifier score {max(effective_tier1, effective_tier2):.2f}) in {default_loc}"
                    )
                else:
                    reason = (
                        f"Unconfirmed classifier alert (tier1 {tier1_score:.2f}) in {default_loc}"
                    )
                    if flagged_excerpt:
                        reason += f": {flagged_excerpt!r}"
            # Cap score below BLOCK threshold when verdict is FLAG (unconfirmed / gated / unstable).
            combined = min(combined, 0.69)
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
                        "detected_text": (
                            (tier2_confirmation.span_text if tier2_confirmation else "")
                            or flagged_excerpt
                            or ""
                        ),
                        "score": round(cls_score, 4),
                    }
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

        # Bad credit ONLY on confirmed BLOCK verdicts; unconfirmed/unstable FLAGs record delta 0.
        if verdict == "BLOCK":
            severity = 1.5 if tier0["hit"] else 1.0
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
            "flags": flags,
            "partially_scanned": bool(partially_scanned),
            "degraded": bool(degraded),
            "language": top_lang.language,
            "signals": signals,
            "findings": findings,
            "bad_credit": bad,
            "bad_credit_delta": delta,
        }
