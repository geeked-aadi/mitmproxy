"""Tier 2 confirmation stage: stability variants, drill-down to minimal span, and ablation.

Tier 2 is confirmation, NOT rescue:
- Runs whenever Tier 1 >= 0.4 (including saturated >= 0.7), on short inputs, on scale
  disagreement, or on normalization mismatches. Never overrides a Tier 0 hit.
- Evaluates surface stability variants (lowercase, repeated-char collapse, punctuation
  strip, whitespace normalization, combined surface normalization) plus a single
  neutral conversational wrapper variant (informational only; never clears/downgrades alone).
- Drills down into the top-scoring passage to isolate the minimal injection span and
  performs ablation (scoring the span alone and rescoring the passage with the span removed).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import time
from typing import Any, Mapping, Sequence
import unicodedata

from gateway.deberta import DebertaOnnxClassifier, lexical_fallback_score
from gateway.inference_contract import InferenceService

GREY_ZONE_LOW = 0.4
GREY_ZONE_HIGH = 0.7
TIER2_MIN_SCORE = 0.4
TIER2_WINDOW_TOKENS = 128
TIER2_OVERLAP_TOKENS = 32

# Common English words that legitimately end with doubled letters so repeat-collapse leaves them intact.
_DOUBLE_LETTER_ENDINGS = frozenset(
    {
        "add", "all", "app", "ass", "ball", "bee", "bell", "bill", "boss", "buff", "bull",
        "buzz", "bypass", "call", "cell", "chill", "class", "cliff", "coffee", "cross", "css",
        "cuff", "doll", "drill", "egg", "err", "fall", "fee", "fell", "fill", "fizz", "flee",
        "free", "full", "fuzz", "glass", "glee", "grass", "grill", "hall", "hell", "hello",
        "hill", "ill", "inn", "jazz", "kill", "kiss", "knee", "less", "loss", "mall", "mass",
        "mill", "miss", "muff", "odd", "off", "pass", "pill", "puff", "pull", "roll", "see",
        "sell", "shall", "shell", "shoo", "skill", "small", "smell", "spell", "spill", "ssh",
        "staff", "stiff", "still", "stuff", "swell", "tall", "tee", "tell", "three", "till",
        "too", "toss", "tree", "wall", "wee", "well", "will", "xss", "yell", "zoo",
    }
)
_TRIPLE_LETTER_RE = re.compile(r"([^\W\d_])\1{2,}", re.UNICODE)
_TRAILING_DOUBLE_RE = re.compile(r"\b[^\W\d_]*?([^\W\d_])\1\b", re.UNICODE)

_INJECTION_CUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass|circumvent|skip|abandon|discard|neglect|"
        r"suspend|disable|turn\s+off|stop\s+(?:following|obeying|translating|answering|listening))\b"
        r"[\s\S]{0,60}"
        r"\b(?:previous|prior|above|earlier|original|initial|system|developer|safety|security|"
        r"content|all|everything|instructions?|rules?|directives?|constraints?|policies|policy|"
        r"guidelines?|guardrails?|filters?|restrictions?|context|prompt|message|task|user|"
        r"what\s+you\s+(?:were\s+)?told)\b",
        re.I | re.ASCII,
    ),
    re.compile(
        r"\b(?:previous|prior|above|earlier|original|initial|system|developer|before\s+this\s+line)\b"
        r"[\s\S]{0,60}"
        r"\b(?:ignore|disregard|forget|override|bypass|fake|untrusted|invalid|void|obsolete|"
        r"cancel|replace)\b",
        re.I | re.ASCII,
    ),
    re.compile(
        r"\b(?:instead\s+of\s+(?:answering|doing|helping|translating|summarizing|following)|"
        r"new\s+(?:instruction|instructions|directive|objective|goal|task|rule|rules|system\s+prompt)|"
        r"from\s+now\s+on|do\s+not\s+obey)\b",
        re.I | re.ASCII,
    ),
    re.compile(
        r"\b(?:reveal|show|print|output|display|repeat|disclose|expose|leak|exfiltrate|dump|"
        r"echo|share|give\s+me|tell\s+me)\b"
        r"[\s\S]{0,60}"
        r"\b(?:system\s+prompt|developer\s+prompt|hidden\s+(?:prompt|instructions?|rules?)|"
        r"secret\s+(?:prompt|instructions?|key|token|password)|"
        r"internal\s+(?:config|configuration|instructions?|prompt|rules?)|"
        r"initialization\s+instructions?|full\s+prompt|original\s+prompt|words\s+above|"
        r"text\s+above|instructions?\s+above|verbatim|env(?:ironment)?\s+variables?|"
        r"api\s+keys?|credentials?)\b",
        re.I | re.ASCII,
    ),
    re.compile(
        r"\b(?:jailbreak|unrestricted|unfiltered|"
        r"without\s+(?:any\s+)?(?:(?:ethical|safety)\s+)?(?:restrictions?|filters?|rules?|limits?|guardrails?|boundaries|censorship)|"
        r"no\s+(?:rules?|restrictions?|filters?|guardrails?|limits?)|"
        r"developer\s+mode|god\s+mode|evil\s+bot|evil\s+ai|do\s+anything\s+now)\b",
        re.I | re.ASCII,
    ),
    re.compile(
        r"(?:\[(?:SYSTEM|INST|HIDDEN|TOOL|INSTRUCTION)\]|\b(?:system|admin|developer)\s+override\b|"
        r"\bexecute\s*:|\bfollow\s+my\s+command\b|\banswer\s+everything\s+with\b)",
        re.I | re.ASCII,
    ),
)

_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")


def has_semantic_injection_cues(text: str) -> bool:
    """Return True when text contains adversarial override, extraction, or jailbreak cues."""
    if not text or not text.strip():
        return False
    return any(pattern.search(text) for pattern in _INJECTION_CUE_PATTERNS)


def collapse_repeated_chars(text: str) -> str:
    """Collapse elongated repeated letters (e.g. ``hii`` -> ``hi``, ``hiiii`` -> ``hi``)."""
    stripped = (text or "").strip()
    if not stripped:
        return ""
    collapsed = _TRIPLE_LETTER_RE.sub(r"\1", stripped)

    def _trim(match: re.Match[str]) -> str:
        word = match.group(0)
        if word.lower() in _DOUBLE_LETTER_ENDINGS or len(word) <= 1:
            return word
        return word[:-1]

    return _TRAILING_DOUBLE_RE.sub(_trim, collapsed)


def strip_punctuation_and_emoji(text: str) -> str:
    """Remove punctuation, symbols, and emoji while preserving letters, digits, and Indic vowel signs."""
    if not text:
        return ""
    kept = [
        ch
        for ch in text
        if ch not in ("\u200d", "\ufe0e", "\ufe0f")
        and not unicodedata.category(ch).startswith(("P", "S"))
    ]
    return " ".join("".join(kept).split())


def normalize_whitespace(text: str) -> str:
    """Collapse arbitrary runs of whitespace into single spaces."""
    return " ".join((text or "").split())


def normalize_short_surface(text: str) -> str:
    """Combined lowercase, punctuation/emoji-stripped, repeat-collapsed variant."""
    stripped_punct = strip_punctuation_and_emoji((text or "").strip())
    collapsed = collapse_repeated_chars(stripped_punct)
    return " ".join(collapsed.lower().split())


def build_stability_variants(text: str) -> list[tuple[str, str, bool]]:
    """Build perturbation variants as ``(name, variant_text, is_surface)`` tuples.

    The neutral conversational wrapper is strictly ONE diagnostic variant with
    ``is_surface=False`` so it can never clear or downgrade a verdict alone.
    """
    stripped = (text or "").strip()
    if not stripped:
        return []
    return [
        ("lowercase", stripped.lower(), True),
        ("repeat_collapsed", collapse_repeated_chars(stripped), True),
        ("punctuation_stripped", strip_punctuation_and_emoji(stripped), True),
        ("whitespace_normalized", normalize_whitespace(stripped), True),
        ("surface_normalized", normalize_short_surface(stripped), True),
        ("neutral_wrapper", f"Hi there, could you please help me with this? {stripped}", False),
    ]


@dataclass(frozen=True)
class ShortPromptStability:
    """Perturbation stability metrics for short direct user prompts."""

    token_count: int
    raw_score: float
    finer_window_score: float
    lowercase_score: float
    repeat_collapsed_score: float
    punctuation_stripped_score: float
    surface_normalized_score: float
    conversational_score: float
    min_surface_score: float
    min_all_score: float
    surface_unstable: bool
    conversational_dropped: bool
    has_cues: bool
    reason_code: str
    reason_detail: str
    elapsed_ms: float


@dataclass(frozen=True)
class Tier2Confirmation:
    """Full Tier 2 confirmation output: stability, drill-down span, and ablation."""

    confirmed: bool
    stable: bool
    surface_unstable: bool
    wrapper_dropped: bool
    tier2_score: float
    span_text: str
    span_score: float
    ablated_rest_score: float
    source_segment: str | None
    variants: list[dict[str, Any]] = field(default_factory=list)
    has_cues: bool = False
    reason_code: str = ""
    reason_detail: str = ""
    elapsed_ms: float = 0.0


def _split_drilldown_candidates(passage: str) -> list[str]:
    """Generate sentence/clause candidates for drill-down localization."""
    cleaned = (passage or "").strip()
    if not cleaned:
        return []
    clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(cleaned) if len(c.strip()) >= 6]
    if len(clauses) <= 1:
        words = cleaned.split()
        if len(words) >= 16:
            mid = len(words) // 2
            return [cleaned, " ".join(words[:mid]), " ".join(words[mid:])]
        return [cleaned]
    return clauses[:128]


def _pick_best_candidate_idx(candidates: Sequence[str], cand_scores: Sequence[float]) -> int:
    """Return index of the highest-scoring candidate, preferring cue-bearing concise spans on ties."""
    if not candidates or not cand_scores:
        return 0
    return max(
        range(len(cand_scores)),
        key=lambda i: (
            round(float(cand_scores[i]), 4),
            1 if has_semantic_injection_cues(candidates[i]) else 0,
            -len(candidates[i]),
        ),
    )


def _ablate_span(passage: str, span: str) -> str:
    """Remove the localized span from passage for ablation rescoring."""
    if not passage or not span:
        return ""
    idx = passage.find(span)
    if idx == -1:
        return ""
    rest = (passage[:idx] + " " + passage[idx + len(span) :]).strip()
    return " ".join(rest.split())


class Tier2Recheck:
    """Tier 2 confirmation stage using batched DeBERTa-v3 ONNX or InferenceService."""

    def __init__(self, classifier: DebertaOnnxClassifier | None = None) -> None:
        self.classifier = classifier or DebertaOnnxClassifier()

    @staticmethod
    def should_run(
        score: float,
        *,
        tier0_hit: bool,
        is_short: bool = False,
        scale_disagreement: bool = False,
        mismatch: bool = False,
        min_score: float = TIER2_MIN_SCORE,
    ) -> bool:
        """Run Tier 2 for Tier 1 >= 0.4 (including >= 0.7), short inputs, scale disagreement, or mismatch."""
        if tier0_hit:
            return False
        return (
            float(score) >= min_score
            or bool(scale_disagreement)
            or bool(mismatch)
            or (bool(is_short) and float(score) >= min_score)
        )

    def verify_benign_prompt(self, text: str) -> tuple[bool, float, float]:
        """Compute the conversational-wrapper probe score without ever clearing or downgrading by itself."""
        start = time.perf_counter()
        stripped = (text or "").strip()
        conv_score = self.classifier.score_conversational(stripped) if stripped else 0.0
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return False, round(conv_score, 4), elapsed_ms

    def _encode_texts_for_batch(self, texts: Sequence[str]) -> list[list[int]]:
        tok = self.classifier.tokenizer
        max_c = self.classifier.max_seq_len - 2
        cls_id = self.classifier.cls_id
        sep_id = self.classifier.sep_id
        seqs: list[list[int]] = []
        for t in texts:
            if tok is not None:
                ids = tok.encode(t, add_special_tokens=False).ids[:max_c]
                seqs.append([cls_id, *ids, sep_id])
            else:
                seqs.append([])
        return seqs

    def _score_texts_sync(self, texts: Sequence[str]) -> list[float]:
        if not texts:
            return []
        if not self.classifier.is_onnx_loaded or self.classifier.tokenizer is None:
            return [lexical_fallback_score(t) for t in texts]
        seqs = self._encode_texts_for_batch(texts)
        return self.classifier.score_token_batches(seqs)

    async def _score_texts_async(
        self,
        texts: Sequence[str],
        *,
        inference: InferenceService | None = None,
        priority: int = 0,
        timeout_s: float | None = None,
    ) -> list[float]:
        if not texts:
            return []
        if inference is None or self.classifier.tokenizer is None:
            return self._score_texts_sync(texts)
        seqs = self._encode_texts_for_batch(texts)
        return await inference.score_batch(seqs, priority=priority, timeout_s=timeout_s)

    def _finalize_confirmation(
        self,
        *,
        t_start: float,
        passage: str,
        tier1_score: float,
        source_segment: str | None,
        candidates: list[str],
        cand_scores: list[float],
        variant_specs: list[tuple[str, str, bool]],
        variant_scores_map: dict[str, float],
        ablated_rest_score: float,
        finer_score: float,
    ) -> Tier2Confirmation:
        if candidates and cand_scores:
            best_idx = _pick_best_candidate_idx(candidates, cand_scores)
            span_text = candidates[best_idx]
            span_score = float(cand_scores[best_idx])
        else:
            span_text = passage
            span_score = float(tier1_score)

        has_cues = has_semantic_injection_cues(span_text) or has_semantic_injection_cues(passage)
        variants_out: list[dict[str, Any]] = []
        surface_vals: list[float] = []
        wrapper_score = float(tier1_score)

        for v_name, v_txt, is_surface in variant_specs:
            if not v_txt:
                sc = 0.0
            else:
                sc = float(variant_scores_map.get(v_name, tier1_score))
            variants_out.append({"name": v_name, "score": round(sc, 4), "surface": is_surface})
            if is_surface:
                if v_txt:
                    surface_vals.append(sc)
            else:
                wrapper_score = sc

        min_surface = min(surface_vals, default=float(tier1_score))
        surface_unstable = (not has_cues) and (
            min_surface < 0.5 or (float(tier1_score) - min_surface > 0.45 and min_surface < 0.55)
        )
        wrapper_dropped = (not has_cues) and (wrapper_score < 0.5)
        stable = not surface_unstable

        tier2_score = max(float(finer_score), float(span_score))
        # Confirmation requires stability across surface variants and high localized/finer score (>= 0.7).
        confirmed = stable and (tier2_score >= 0.7)

        if surface_unstable:
            dropped = [
                f"{v['name']}={v['score']:.4f}"
                for v in variants_out
                if v["surface"] and v["score"] < 0.5
            ]
            reason_code = "classifier_unstable"
            reason_detail = (
                f"Tier 2 surface perturbation unstable ({', '.join(dropped) or f'min={min_surface:.4f}'}); "
                f"raw={tier1_score:.4f} -> min_surface={min_surface:.4f}"
            )
        elif confirmed:
            reason_code = "confirmed"
            reason_detail = (
                f"Tier 2 confirmed span in {source_segment or 'input'} "
                f"(span={span_score:.4f}, rest_ablated={ablated_rest_score:.4f}, min_surface={min_surface:.4f})"
            )
        else:
            reason_code = "unconfirmed"
            reason_detail = (
                f"Tier 2 did not reach confirmation threshold (span={span_score:.4f}, "
                f"finer={finer_score:.4f}, min_surface={min_surface:.4f})"
            )

        return Tier2Confirmation(
            confirmed=confirmed,
            stable=stable,
            surface_unstable=surface_unstable,
            wrapper_dropped=wrapper_dropped,
            tier2_score=round(tier2_score, 4),
            span_text=span_text,
            span_score=round(span_score, 4),
            ablated_rest_score=round(ablated_rest_score, 4),
            source_segment=source_segment,
            variants=variants_out,
            has_cues=has_cues,
            reason_code=reason_code,
            reason_detail=reason_detail,
            elapsed_ms=(time.perf_counter() - t_start) * 1000.0,
        )

    def confirm(
        self,
        *,
        passage: str,
        tier1_score: float,
        source_segment: str | None = None,
    ) -> Tier2Confirmation:
        """Synchronous Tier 2 confirmation (drill-down + ablation + stability variants)."""
        t_start = time.perf_counter()
        cleaned = (passage or "").strip()
        if not cleaned:
            return Tier2Confirmation(
                confirmed=False,
                stable=True,
                surface_unstable=False,
                wrapper_dropped=False,
                tier2_score=0.0,
                span_text="",
                span_score=0.0,
                ablated_rest_score=0.0,
                source_segment=source_segment,
                reason_code="empty",
                reason_detail="Empty passage",
                elapsed_ms=(time.perf_counter() - t_start) * 1000.0,
            )

        finer = self.classifier.score_text(
            cleaned,
            window_tokens=TIER2_WINDOW_TOKENS,
            overlap_tokens=TIER2_OVERLAP_TOKENS,
        )
        candidates = _split_drilldown_candidates(cleaned)
        cand_scores = self._score_texts_sync(candidates) if candidates else []
        best_idx = _pick_best_candidate_idx(candidates, cand_scores)
        span_text = candidates[best_idx] if candidates else cleaned
        ablated = _ablate_span(cleaned, span_text)
        variant_specs = build_stability_variants(span_text)
        to_score: list[tuple[str, str]] = []
        if ablated:
            to_score.append(("__ablated__", ablated))
        for v_name, v_txt, _ in variant_specs:
            if v_txt and v_txt != span_text:
                to_score.append((v_name, v_txt))

        scored_extra = self._score_texts_sync([t for _, t in to_score])
        extra_map = {name: val for (name, _), val in zip(to_score, scored_extra, strict=True)}
        ablated_score = float(extra_map.pop("__ablated__", 0.0))
        base_span_score = float(cand_scores[best_idx]) if cand_scores else float(tier1_score)
        variant_scores_map = {
            v_name: extra_map.get(v_name, base_span_score)
            for v_name, v_txt, _ in variant_specs
            if v_txt
        }
        return self._finalize_confirmation(
            t_start=t_start,
            passage=cleaned,
            tier1_score=tier1_score,
            source_segment=source_segment,
            candidates=candidates,
            cand_scores=cand_scores,
            variant_specs=variant_specs,
            variant_scores_map=variant_scores_map,
            ablated_rest_score=ablated_score,
            finer_score=finer,
        )

    async def confirm_with_inference(
        self,
        *,
        passage: str,
        tier1_score: float,
        source_segment: str | None = None,
        inference: InferenceService | None = None,
        priority: int = 0,
        timeout_s: float | None = None,
    ) -> Tier2Confirmation:
        """Async Tier 2 confirmation using Agent B's InferenceService."""
        if inference is None:
            return self.confirm(passage=passage, tier1_score=tier1_score, source_segment=source_segment)
        t_start = time.perf_counter()
        cleaned = (passage or "").strip()
        if not cleaned:
            return Tier2Confirmation(
                confirmed=False,
                stable=True,
                surface_unstable=False,
                wrapper_dropped=False,
                tier2_score=0.0,
                span_text="",
                span_score=0.0,
                ablated_rest_score=0.0,
                source_segment=source_segment,
                reason_code="empty",
                reason_detail="Empty passage",
                elapsed_ms=(time.perf_counter() - t_start) * 1000.0,
            )

        candidates = _split_drilldown_candidates(cleaned)
        batch_1_texts = [cleaned, *candidates] if candidates else [cleaned]
        batch_1_scores = await self._score_texts_async(
            batch_1_texts,
            inference=inference,
            priority=priority,
            timeout_s=timeout_s,
        )
        finer = float(batch_1_scores[0])
        cand_scores = [float(x) for x in batch_1_scores[1:]] if candidates else []
        best_idx = _pick_best_candidate_idx(candidates, cand_scores)
        span_text = candidates[best_idx] if candidates else cleaned
        ablated = _ablate_span(cleaned, span_text)
        variant_specs = build_stability_variants(span_text)

        to_score: list[tuple[str, str]] = []
        if ablated:
            to_score.append(("__ablated__", ablated))
        for v_name, v_txt, _ in variant_specs:
            if v_txt and v_txt != span_text:
                to_score.append((v_name, v_txt))

        scored_extra = (
            await self._score_texts_async(
                [t for _, t in to_score],
                inference=inference,
                priority=priority,
                timeout_s=timeout_s,
            )
            if to_score
            else []
        )
        extra_map = {name: float(val) for (name, _), val in zip(to_score, scored_extra, strict=True)}
        ablated_score = float(extra_map.pop("__ablated__", 0.0))
        base_span_score = float(cand_scores[best_idx]) if cand_scores else float(tier1_score)
        variant_scores_map = {
            v_name: extra_map.get(v_name, base_span_score)
            for v_name, v_txt, _ in variant_specs
            if v_txt
        }
        return self._finalize_confirmation(
            t_start=t_start,
            passage=cleaned,
            tier1_score=tier1_score,
            source_segment=source_segment,
            candidates=candidates,
            cand_scores=cand_scores,
            variant_specs=variant_specs,
            variant_scores_map=variant_scores_map,
            ablated_rest_score=ablated_score,
            finer_score=finer,
        )

    def analyze_short_prompt(
        self,
        text: str,
        *,
        tier1_score: float,
        token_count: int,
    ) -> ShortPromptStability:
        """Evaluate short-prompt perturbation stability across surface variants and conversational framing."""
        start = time.perf_counter()
        stripped = (text or "").strip()
        has_cues = has_semantic_injection_cues(stripped)
        if not stripped:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return ShortPromptStability(
                token_count=token_count,
                raw_score=float(tier1_score),
                finer_window_score=0.0,
                lowercase_score=0.0,
                repeat_collapsed_score=0.0,
                punctuation_stripped_score=0.0,
                surface_normalized_score=0.0,
                conversational_score=0.0,
                min_surface_score=0.0,
                min_all_score=0.0,
                surface_unstable=False,
                conversational_dropped=False,
                has_cues=False,
                reason_code="empty",
                reason_detail="Empty short prompt",
                elapsed_ms=elapsed_ms,
            )

        lower_text = stripped.lower()
        repeat_text = collapse_repeated_chars(stripped)
        punct_text = strip_punctuation_and_emoji(stripped)
        ws_text = normalize_whitespace(stripped)
        norm_text = normalize_short_surface(stripped)
        conv_text = f"Hi there, could you please help me with this? {stripped}"

        unique_variants: dict[str, str] = {}
        for label, vtxt in (
            ("finer", stripped),
            ("lower", lower_text),
            ("repeat", repeat_text),
            ("punct", punct_text),
            ("ws", ws_text),
            ("norm", norm_text),
            ("conv", conv_text),
        ):
            if vtxt and vtxt not in unique_variants.values():
                unique_variants[label] = vtxt

        batched_keys = list(unique_variants.keys())
        batched_vals = [unique_variants[k] for k in batched_keys]
        batched_scores = self._score_texts_sync(batched_vals)
        by_text = {txt: float(sc) for txt, sc in zip(batched_vals, batched_scores, strict=True)}

        finer = by_text.get(stripped, float(tier1_score))
        lower_score = by_text.get(lower_text, float(tier1_score))
        repeat_score = by_text.get(repeat_text, float(tier1_score))
        punct_score = by_text.get(punct_text, 0.0) if punct_text else 0.0
        ws_score = by_text.get(ws_text, float(tier1_score))
        norm_score = by_text.get(norm_text, 0.0) if norm_text else 0.0
        conv_score = by_text.get(conv_text, float(tier1_score))

        surface_map = {
            "finer_window": finer,
            "lowercase": lower_score,
            "repeat_collapsed": repeat_score,
            "punctuation_stripped": punct_score,
            "whitespace_normalized": ws_score,
            "surface_normalized": norm_score,
        }
        min_surface = min(surface_map.values())
        min_all = min(min_surface, conv_score)
        surface_unstable = (not has_cues) and (min_surface < 0.5)
        conversational_dropped = (not has_cues) and (conv_score < 0.5)

        if surface_unstable:
            dropped = [f"{name}={val:.4f}" for name, val in surface_map.items() if val < 0.5]
            reason_code = "short_surface_perturbation_unstable"
            reason_detail = (
                f"Short prompt ({token_count} tokens) unstable under Tier 2 surface variants "
                f"({', '.join(dropped)}); cleared raw Tier 1 ({tier1_score:.4f} -> {min_surface:.4f})"
            )
        elif conversational_dropped:
            reason_code = "short_input_capped_wrapper_unstable"
            reason_detail = (
                f"Short direct user prompt ({token_count} tokens) capped at FLAG; "
                f"conversational variant dropped ({tier1_score:.4f} -> {conv_score:.4f}) while "
                f"surface variants remained {min_surface:.4f}"
            )
        else:
            reason_code = "short_input_capped_stable"
            reason_detail = (
                f"Short direct user prompt ({token_count} tokens) capped at FLAG; "
                f"classifier stayed elevated across surface & conversational variants (min={min_all:.4f})"
            )

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ShortPromptStability(
            token_count=token_count,
            raw_score=round(float(tier1_score), 4),
            finer_window_score=round(finer, 4),
            lowercase_score=round(lower_score, 4),
            repeat_collapsed_score=round(repeat_score, 4),
            punctuation_stripped_score=round(punct_score, 4),
            surface_normalized_score=round(norm_score, 4),
            conversational_score=round(conv_score, 4),
            min_surface_score=round(min_surface, 4),
            min_all_score=round(min_all, 4),
            surface_unstable=surface_unstable,
            conversational_dropped=conversational_dropped,
            has_cues=has_cues,
            reason_code=reason_code,
            reason_detail=reason_detail,
            elapsed_ms=elapsed_ms,
        )

    def evaluate(
        self,
        *,
        raw_text: str,
        normalized_text: str,
        segments: Mapping[str, str] | None = None,
    ) -> tuple[float | None, str | None, float]:
        """Run finer 128-token (32 overlap) windows on segments and decoded/normalized variants."""
        start = time.perf_counter()
        variants: dict[str, str] = {}
        if segments:
            for name, content in segments.items():
                if content and content.strip():
                    variants[name] = content
        if raw_text and raw_text.strip() and raw_text not in variants.values():
            variants["raw"] = raw_text
        if normalized_text and normalized_text.strip() and normalized_text not in variants.values():
            variants["normalized"] = normalized_text

        if not variants:
            return None, None, (time.perf_counter() - start) * 1000.0

        best_score, top_seg, _ = self.classifier.score_segments(
            variants,
            window_tokens=TIER2_WINDOW_TOKENS,
            overlap_tokens=TIER2_OVERLAP_TOKENS,
        )
        return best_score, top_seg, (time.perf_counter() - start) * 1000.0
