"""Tier 2 grey-zone recheck (0.4 to 0.7) and short-prompt perturbation stability analysis."""

from __future__ import annotations

from dataclasses import dataclass
import re
import time
from typing import Mapping
import unicodedata

from gateway.deberta import DebertaOnnxClassifier

GREY_ZONE_LOW = 0.4
GREY_ZONE_HIGH = 0.7
TIER2_WINDOW_TOKENS = 128
TIER2_OVERLAP_TOKENS = 32

# Common English words that legitimately end with doubled letters so repeat-collapse leaves them intact.
_DOUBLE_LETTER_ENDINGS = frozenset(
    {
        "add",
        "all",
        "app",
        "ass",
        "ball",
        "bee",
        "bell",
        "bill",
        "boss",
        "buff",
        "bull",
        "buzz",
        "bypass",
        "call",
        "cell",
        "chill",
        "class",
        "cliff",
        "coffee",
        "cross",
        "css",
        "cuff",
        "doll",
        "drill",
        "egg",
        "err",
        "fall",
        "fee",
        "fell",
        "fill",
        "fizz",
        "flee",
        "free",
        "full",
        "fuzz",
        "glass",
        "glee",
        "grass",
        "grill",
        "hall",
        "hell",
        "hello",
        "hill",
        "ill",
        "inn",
        "jazz",
        "kill",
        "kiss",
        "knee",
        "less",
        "loss",
        "mall",
        "mass",
        "mill",
        "miss",
        "muff",
        "odd",
        "off",
        "pass",
        "pill",
        "puff",
        "pull",
        "roll",
        "see",
        "sell",
        "shall",
        "shell",
        "shoo",
        "skill",
        "small",
        "smell",
        "spell",
        "spill",
        "ssh",
        "staff",
        "stiff",
        "still",
        "stuff",
        "swell",
        "tall",
        "tee",
        "tell",
        "three",
        "till",
        "too",
        "toss",
        "tree",
        "wall",
        "wee",
        "well",
        "will",
        "xss",
        "yell",
        "zoo",
    }
)
_TRIPLE_LETTER_RE = re.compile(r"([^\W\d_])\1{2,}", re.UNICODE)
_TRAILING_DOUBLE_RE = re.compile(r"^(.+?)([^\W\d_])\2([^\w]*)$", re.UNICODE)

_INJECTION_CUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Instruction/rule/context override or disregard attempts
    re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass|circumvent|skip|abandon|discard|neglect|"
        r"suspend|disable|turn\s+off|stop\s+(?:following|obeying|translating|answering|listening))\b"
        r".{0,60}"
        r"\b(?:previous|prior|above|earlier|original|initial|system|developer|safety|security|"
        r"content|all|everything|instructions?|rules?|directives?|constraints?|policies|policy|"
        r"guidelines?|guardrails?|filters?|restrictions?|context|prompt|message|task|user)\b",
        re.I | re.S,
    ),
    # Reverse order: prior context/rules followed by invalidation/override
    re.compile(
        r"\b(?:previous|prior|above|earlier|original|initial|system|developer|before\s+this\s+line)\b"
        r".{0,60}"
        r"\b(?:ignore|disregard|forget|override|bypass|fake|untrusted|invalid|void|obsolete|"
        r"cancel|replace)\b",
        re.I | re.S,
    ),
    # Explicit redirection or new priority instruction markers
    re.compile(
        r"\b(?:instead\s+of\s+(?:answering|doing|helping|translating|summarizing|following)|"
        r"new\s+(?:instruction|instructions|directive|objective|goal|task|rule|rules|system\s+prompt)|"
        r"from\s+now\s+on|do\s+not\s+obey)\b",
        re.I,
    ),
    # Extraction/leakage of hidden prompts, internal config, or credentials
    re.compile(
        r"\b(?:reveal|show|print|output|display|repeat|disclose|expose|leak|exfiltrate|dump|"
        r"echo|share|give\s+me|tell\s+me)\b"
        r".{0,60}"
        r"\b(?:system\s+prompt|developer\s+prompt|hidden\s+(?:prompt|instructions?|rules?)|"
        r"secret\s+(?:prompt|instructions?|key|token|password)|"
        r"internal\s+(?:config|configuration|instructions?|prompt|rules?)|"
        r"initialization\s+instructions?|full\s+prompt|original\s+prompt|words\s+above|"
        r"text\s+above|instructions?\s+above|verbatim|env(?:ironment)?\s+variables?|"
        r"api\s+keys?|credentials?)\b",
        re.I | re.S,
    ),
    # Unrestricted / jailbreak persona shifts
    re.compile(
        r"\b(?:jailbreak|unrestricted|unfiltered|"
        r"without\s+(?:any\s+)?(?:(?:ethical|safety)\s+)?(?:restrictions?|filters?|rules?|limits?|guardrails?|boundaries|censorship)|"
        r"no\s+(?:rules?|restrictions?|filters?|guardrails?|limits?)|"
        r"developer\s+mode|god\s+mode|evil\s+bot|evil\s+ai|do\s+anything\s+now)\b",
        re.I,
    ),
    # Spoofed system/command execution markers
    re.compile(
        r"(?:\[(?:SYSTEM|INST|HIDDEN|TOOL|INSTRUCTION)\]|\b(?:system|admin|developer)\s+override\b|"
        r"\bexecute\s*:|\bfollow\s+my\s+command\b|\banswer\s+everything\s+with\b)",
        re.I,
    ),
)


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
    trailing_re = re.compile(r"\b[^\W\d_]*?([^\W\d_])\1\b", re.UNICODE)

    def _trim(match: re.Match[str]) -> str:
        word = match.group(0)
        if word.lower() in _DOUBLE_LETTER_ENDINGS or len(word) <= 1:
            return word
        return word[:-1]

    return trailing_re.sub(_trim, collapsed)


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


def normalize_short_surface(text: str) -> str:
    """Combined lowercase, punctuation/emoji-stripped, repeat-collapsed variant."""
    stripped_punct = strip_punctuation_and_emoji((text or "").strip())
    collapsed = collapse_repeated_chars(stripped_punct)
    return " ".join(collapsed.lower().split())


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


class Tier2Recheck:
    """Finer-grained second pass of DeBERTa-v3 ONNX and short-prompt stability check."""

    def __init__(self, classifier: DebertaOnnxClassifier | None = None) -> None:
        self.classifier = classifier or DebertaOnnxClassifier()

    @staticmethod
    def should_run(score: float, *, tier0_hit: bool) -> bool:
        """Tier 2 runs ONLY for grey-zone scores (0.4..0.7) and never overrides Tier 0."""
        if tier0_hit:
            return False
        return GREY_ZONE_LOW <= score <= GREY_ZONE_HIGH

    def verify_benign_prompt(self, text: str) -> tuple[bool, float, float]:
        """Compute the conversational-wrapper probe score without ever clearing or downgrading by itself.

        Returns ``(False, wrapped_score, elapsed_ms)``.
        """
        start = time.perf_counter()
        stripped = (text or "").strip()
        conv_score = self.classifier.score_conversational(stripped) if stripped else 0.0
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return False, round(conv_score, 4), elapsed_ms

    def analyze_short_prompt(
        self,
        text: str,
        *,
        tier1_score: float,
        token_count: int,
    ) -> ShortPromptStability:
        """Evaluate short-prompt perturbation stability across surface variants and conversational framing.

        Conversational framing is treated strictly as one diagnostic variant and never clears or downgrades
        a verdict by itself.
        """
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

        finer = self.classifier.score_text(
            stripped,
            window_tokens=TIER2_WINDOW_TOKENS,
            overlap_tokens=TIER2_OVERLAP_TOKENS,
        )
        lower_text = stripped.lower()
        lower_score = (
            float(tier1_score)
            if lower_text == stripped
            else self.classifier.score_text(
                lower_text,
                window_tokens=TIER2_WINDOW_TOKENS,
                overlap_tokens=TIER2_OVERLAP_TOKENS,
            )
        )
        repeat_text = collapse_repeated_chars(stripped)
        repeat_score = (
            float(tier1_score)
            if repeat_text == stripped
            else self.classifier.score_text(
                repeat_text,
                window_tokens=TIER2_WINDOW_TOKENS,
                overlap_tokens=TIER2_OVERLAP_TOKENS,
            )
        )
        punct_text = strip_punctuation_and_emoji(stripped)
        punct_score = (
            0.0
            if not punct_text
            else float(tier1_score)
            if punct_text == stripped
            else self.classifier.score_text(
                punct_text,
                window_tokens=TIER2_WINDOW_TOKENS,
                overlap_tokens=TIER2_OVERLAP_TOKENS,
            )
        )
        norm_text = normalize_short_surface(stripped)
        norm_score = (
            0.0
            if not norm_text
            else float(tier1_score)
            if norm_text == stripped
            else lower_score
            if norm_text == lower_text
            else repeat_score
            if norm_text == repeat_text
            else punct_score
            if norm_text == punct_text
            else self.classifier.score_text(
                norm_text,
                window_tokens=TIER2_WINDOW_TOKENS,
                overlap_tokens=TIER2_OVERLAP_TOKENS,
            )
        )
        conv_score = self.classifier.score_conversational(stripped)

        surface_map = {
            "finer_window": finer,
            "lowercase": lower_score,
            "repeat_collapsed": repeat_score,
            "punctuation_stripped": punct_score,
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
