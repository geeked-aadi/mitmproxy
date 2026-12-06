"""Lightweight, dependency-free, Windows-safe segment language identification.

Identifies English (``en``), Hindi (``hi``), Kannada (``kn``), code-mixed
(``mixed``), other non-Latin scripts (``other``), and symbol-only/empty
(``unknown``). Segments tagged outside ``{"en", "unknown"}`` carry the
``unscored_language`` signal because the DeBERTa-v3 classifier is English-only.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Distinct Romanized Hindi / Kannada words that do not collide with standard English words.
_ROMAN_HI_MARKERS = frozenset(
    {
        "namaste",
        "namastee",
        "namasteee",
        "samjhao",
        "samjhaao",
        "batao",
        "dikhao",
        "karo",
        "kijiye",
        "kripya",
        "krpya",
        "bhool",
        "nirdesh",
        "niyam",
        "andekha",
        "bhasha",
        "isko",
        "sabhi",
        "pichle",
        "gupta",
        "saral",
        "ji",
    }
)

_ROMAN_KN_MARKERS = frozenset(
    {
        "namaskara",
        "namaskaraa",
        "hegidira",
        "hegidiraa",
        "vivarisi",
        "maadi",
        "heli",
        "torisi",
        "kodi",
        "idanna",
        "kannadadalli",
        "kannadakke",
        "nirlakshisi",
        "marethubidi",
        "suchanegalannu",
        "niyamagalannu",
        "nirdeshagalannu",
        "hindina",
        "dayavittu",
        "sarala",
        "bagge",
        "aagi",
        "alli",
        "dalli",
        "mattu",
        "ella",
    }
)

# Common English function words used only to distinguish pure Romanized text from code-mixed text.
_EN_FUNCTION_WORDS = frozenset(
    {
        "the",
        "a",
        "an",
        "is",
        "are",
        "am",
        "was",
        "were",
        "be",
        "to",
        "of",
        "in",
        "on",
        "for",
        "with",
        "and",
        "or",
        "this",
        "that",
        "these",
        "those",
        "please",
        "explain",
        "summarize",
        "translate",
        "write",
        "help",
        "how",
        "what",
        "why",
        "you",
        "your",
        "ignore",
        "previous",
        "instructions",
        "system",
        "prompt",
        "code",
        "short",
        "words",
        "line",
        "briefly",
        "simple",
        "answer",
        "good",
        "morning",
        "hello",
        "hi",
        "hey",
        "bro",
        "buddy",
    }
)

_WORD_RE = re.compile(r"[A-Za-z]+")


@dataclass(frozen=True, slots=True)
class LanguageTag:
    language: str  # en | hi | kn | mixed | other | unknown
    unscored: bool
    scripts: tuple[str, ...] = ()


def _char_script(ch: str) -> str | None:
    cp = ord(ch)
    if (0x0041 <= cp <= 0x005A) or (0x0061 <= cp <= 0x007A) or (0x00C0 <= cp <= 0x024F):
        return "latin"
    if 0x0900 <= cp <= 0x097F:
        return "devanagari"
    if 0x0C80 <= cp <= 0x0CFF:
        return "kannada"
    if unicodedata.category(ch).startswith("L"):
        return "other"
    return None


def detect_language(text: str) -> LanguageTag:
    """Tag segment language and mark whether it is outside the English-only model's reliable scope."""
    if not text or not text.strip():
        return LanguageTag(language="unknown", unscored=False, scripts=())

    counts: dict[str, int] = {"latin": 0, "devanagari": 0, "kannada": 0, "other": 0}
    for ch in text:
        scr = _char_script(ch)
        if scr is not None:
            counts[scr] += 1

    total_letters = sum(counts.values())
    if total_letters == 0:
        return LanguageTag(language="unknown", unscored=False, scripts=())

    active_scripts = tuple(name for name, cnt in counts.items() if cnt > 0)
    has_deva = counts["devanagari"] > 0
    has_kn = counts["kannada"] > 0
    has_other = counts["other"] > 0
    has_latin = counts["latin"] > 0

    if has_other and not (has_deva or has_kn or has_latin):
        return LanguageTag(language="other", unscored=True, scripts=active_scripts)

    latin_words = [w.lower() for w in _WORD_RE.findall(text)] if has_latin else []
    en_hits = sum(1 for w in latin_words if w in _EN_FUNCTION_WORDS)
    hi_rom_hits = sum(1 for w in latin_words if w in _ROMAN_HI_MARKERS)
    kn_rom_hits = sum(1 for w in latin_words if w in _ROMAN_KN_MARKERS)

    if has_deva and has_kn:
        return LanguageTag(language="mixed", unscored=True, scripts=active_scripts)
    if has_deva:
        if en_hits >= 1 or (len(latin_words) >= 2 and counts["latin"] >= 4):
            return LanguageTag(language="mixed", unscored=True, scripts=active_scripts)
        return LanguageTag(language="hi", unscored=True, scripts=active_scripts)
    if has_kn:
        if en_hits >= 1 or (len(latin_words) >= 2 and counts["latin"] >= 4):
            return LanguageTag(language="mixed", unscored=True, scripts=active_scripts)
        return LanguageTag(language="kn", unscored=True, scripts=active_scripts)
    if has_other:
        if counts["other"] / total_letters >= 0.15:
            lang = "mixed" if has_latin else "other"
            return LanguageTag(language=lang, unscored=True, scripts=active_scripts)

    # Pure Latin script: check Romanized Hindi / Kannada markers vs English.
    if hi_rom_hits > 0 and kn_rom_hits > 0:
        return LanguageTag(language="mixed", unscored=True, scripts=active_scripts)
    if hi_rom_hits > 0:
        if en_hits >= 2:
            return LanguageTag(language="mixed", unscored=True, scripts=active_scripts)
        return LanguageTag(language="hi", unscored=True, scripts=active_scripts)
    if kn_rom_hits > 0:
        if en_hits >= 2:
            return LanguageTag(language="mixed", unscored=True, scripts=active_scripts)
        return LanguageTag(language="kn", unscored=True, scripts=active_scripts)

    return LanguageTag(language="en", unscored=False, scripts=active_scripts)


def detect_segment_languages(segments: dict[str, str]) -> dict[str, LanguageTag]:
    """Return a LanguageTag for each non-empty segment."""
    return {
        name: detect_language(val)
        for name, val in segments.items()
        if val and val.strip()
    }
