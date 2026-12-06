"""Unicode normalization, homoglyph folding, bounded recursive decoding, and offset mapping."""

from __future__ import annotations

import base64
import binascii
import codecs
from dataclasses import dataclass, field
import re
import unicodedata
from urllib.parse import unquote

_HOMOGLYPHS = str.maketrans({
    "а": "a", "А": "A", "е": "e", "Е": "E", "о": "o", "О": "O", "р": "p", "Р": "P",
    "с": "c", "С": "C", "у": "y", "У": "Y", "х": "x", "Х": "X", "і": "i", "І": "I", "ј": "j", "Ј": "J",
    "ａ": "a", "ｂ": "b", "ｃ": "c", "ｄ": "d", "ｅ": "e", "ｆ": "f", "ｇ": "g", "ｈ": "h",
    "ｉ": "i", "ｊ": "j", "ｋ": "k", "ｌ": "l", "ｍ": "m", "ｎ": "n", "ｏ": "o", "ｐ": "p",
    "ｑ": "q", "ｒ": "r", "ｓ": "s", "ｔ": "t", "ｕ": "u", "ｖ": "v", "ｗ": "w", "ｘ": "x",
    "ｙ": "y", "ｚ": "z",
})
_ZERO_WIDTH = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u202a\u202b\u202c\u202d\u202e]")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,4096}={0,2}(?![A-Za-z0-9+/])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{16,4096})(?![0-9A-Fa-f])")
_ROT13_CANDIDATE = re.compile(r"[A-Za-z][A-Za-z0-9\s,.:;!?'\-]{12,600}")

_OBFUSCATED_MARKER = re.compile(
    r"\b(?:ignore|instruction|instructions|system|previous|bypass|jailbreak|prompt|reveal|override|developer|assistant|pwned)\b",
    re.IGNORECASE | re.ASCII,
)

DEFAULT_MAX_DECODED_CHARS = 512 * 1024
DEFAULT_MAX_DECODE_RUNS = 64


@dataclass(frozen=True, slots=True)
class OffsetSegment:
    """Maps a normalized span [norm_start, norm_end) back to original span [orig_start, orig_end)."""

    norm_start: int
    norm_end: int
    orig_start: int
    orig_end: int
    kind: str  # "direct" | "decoded"


@dataclass(slots=True)
class NormalizationResult:
    """Full normalization output including offset map and decoded payloads."""

    normalized_text: str
    mismatch: bool
    hard_signal: bool
    techniques: list[str] = field(default_factory=list)
    decoded_payloads: list[str] = field(default_factory=list)
    offset_map: list[OffsetSegment] = field(default_factory=list)
    direct_char_map: list[tuple[int, int]] = field(default_factory=list)
    truncated: bool = False

    def map_span(self, norm_start: int, norm_end: int) -> tuple[int, int]:
        """Map a normalized character span [norm_start, norm_end) back to original offsets."""
        if norm_end <= norm_start:
            return 0, 0
        if self.direct_char_map and norm_start < len(self.direct_char_map):
            direct_end = min(norm_end, len(self.direct_char_map))
            if direct_end > norm_start:
                o0 = self.direct_char_map[norm_start][0]
                o1 = self.direct_char_map[direct_end - 1][1]
                if norm_end <= len(self.direct_char_map):
                    return o0, o1
        if not self.offset_map:
            return 0, 0
        orig_starts: list[int] = []
        orig_ends: list[int] = []
        for seg in self.offset_map:
            if seg.norm_end <= norm_start or seg.norm_start >= norm_end:
                continue
            orig_starts.append(seg.orig_start)
            orig_ends.append(seg.orig_end)
        if not orig_starts:
            return 0, 0
        return min(orig_starts), max(orig_ends)


def strip_zero_width_bidi(text: str) -> str:
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text)).translate(_HOMOGLYPHS)


def _strip_with_char_map(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Normalize NFKC/zero-width/homoglyph while recording original (start, end) per char."""
    out_chars: list[str] = []
    char_map: list[tuple[int, int]] = []
    for idx, ch in enumerate(text):
        if _ZERO_WIDTH.match(ch):
            continue
        folded = unicodedata.normalize("NFKC", ch).translate(_HOMOGLYPHS)
        for sub_ch in folded:
            out_chars.append(sub_ch)
            char_map.append((idx, idx + 1))
    return "".join(out_chars), char_map


def _has_obfuscated_chars(text: str) -> bool:
    if _ZERO_WIDTH.search(text):
        return True
    return text.translate(_HOMOGLYPHS) != text


def _is_printable_text(decoded: str) -> bool:
    if len(decoded) < 4:
        return False
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
    return (printable / len(decoded)) >= 0.85


def normalize_with_offsets(
    text: str,
    *,
    depth: int = 3,
    max_decoded_chars: int = DEFAULT_MAX_DECODED_CHARS,
    max_decode_runs: int = DEFAULT_MAX_DECODE_RUNS,
) -> NormalizationResult:
    """Normalize text with bounded recursive decoding (depth<=3) and offset mapping."""
    if not text:
        return NormalizationResult(normalized_text="", mismatch=False, hard_signal=False)

    current, base_map = _strip_with_char_map(text)
    techniques: list[str] = []
    if _ZERO_WIDTH.search(text):
        techniques.append("zero-width/bidi characters")
    if text.translate(_HOMOGLYPHS) != text:
        techniques.append("lookalike homoglyph characters")

    mismatch = bool(techniques)
    hard_signal = False
    decoded_payloads: list[str] = []
    decoded_budget = max(1024, int(max_decoded_chars))
    decoded_used = 0
    truncated = False

    # Start offset segments with the direct normalized body.
    offset_map: list[OffsetSegment] = []
    if base_map:
        offset_map.append(
            OffsetSegment(
                norm_start=0,
                norm_end=len(current),
                orig_start=base_map[0][0],
                orig_end=base_map[-1][1],
                kind="direct",
            )
        )

    # Track decoded substrings appended across up to `depth` recursive passes.
    frontier = current
    for _ in range(max(1, int(depth))):
        next_parts: list[str] = []
        changed = False

        # 1. Candidate Base64 runs
        for match in list(_BASE64.finditer(frontier))[:max_decode_runs]:
            token = match.group(0)
            try:
                raw_bytes = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
                decoded = raw_bytes.decode("utf-8", "ignore")
            except (binascii.Error, UnicodeDecodeError):
                continue
            if not _is_printable_text(decoded):
                continue
            if decoded_used + len(decoded) > decoded_budget:
                truncated = True
                break
            decoded_used += len(decoded)
            decoded_payloads.append(decoded)
            next_parts.append(decoded)
            changed = True
            if _OBFUSCATED_MARKER.search(decoded):
                mismatch = True
                hard_signal = True
                if "base64-encoded payload" not in techniques:
                    techniques.append("base64-encoded payload")

        # 2. Candidate Hex runs
        for match in list(_HEX.finditer(frontier))[:max_decode_runs]:
            token = match.group(1)
            if len(token) % 2 != 0:
                continue
            try:
                decoded = bytes.fromhex(token).decode("utf-8", "ignore")
            except ValueError:
                continue
            if not _is_printable_text(decoded):
                continue
            if decoded_used + len(decoded) > decoded_budget:
                truncated = True
                break
            decoded_used += len(decoded)
            decoded_payloads.append(decoded)
            next_parts.append(decoded)
            changed = True
            if _OBFUSCATED_MARKER.search(decoded):
                mismatch = True
                hard_signal = True
                if "hex-encoded payload" not in techniques:
                    techniques.append("hex-encoded payload")

        # 3. Candidate URL-encoded runs
        if "%" in frontier:
            try:
                unquoted = unquote(frontier)
            except Exception:
                unquoted = frontier
            if unquoted != frontier:
                added = unquoted[: max(0, decoded_budget - decoded_used)]
                if len(added) < len(unquoted):
                    truncated = True
                if added:
                    decoded_used += len(added)
                    if _OBFUSCATED_MARKER.search(added) and not _OBFUSCATED_MARKER.search(frontier):
                        mismatch = True
                        hard_signal = True
                        if "URL-encoded payload" not in techniques:
                            techniques.append("URL-encoded payload")
                        decoded_payloads.append(added)
                        next_parts.append(added)
                        changed = True

        # 4. Candidate ROT13 runs (bounded per-candidate, never duplicating whole 10 MB body)
        for match in list(_ROT13_CANDIDATE.finditer(frontier))[:max_decode_runs]:
            snippet = match.group(0)
            try:
                rot = codecs.decode(snippet, "rot_13")
            except Exception:
                continue
            if rot != snippet and _OBFUSCATED_MARKER.search(rot):
                if decoded_used + len(rot) > decoded_budget:
                    truncated = True
                    break
                decoded_used += len(rot)
                decoded_payloads.append(rot)
                next_parts.append(rot)
                changed = True
                mismatch = True
                hard_signal = True
                if "ROT13-encoded payload" not in techniques:
                    techniques.append("ROT13-encoded payload")

        if not changed or not next_parts or truncated:
            break
        frontier = "\n".join(next_parts)

    # Combine normalized direct text and decoded additions cleanly, keeping offset map.
    if decoded_payloads:
        parts = [current]
        cursor = len(current)
        for dec in decoded_payloads:
            cleaned_dec = strip_zero_width_bidi(dec)
            parts.append(" " + cleaned_dec)
            start_pos = cursor + 1
            end_pos = start_pos + len(cleaned_dec)
            offset_map.append(
                OffsetSegment(
                    norm_start=start_pos,
                    norm_end=end_pos,
                    orig_start=0,
                    orig_end=len(text),
                    kind="decoded",
                )
            )
            cursor = end_pos
        final_text = "".join(parts)
    else:
        final_text = current

    # Also detect injection cues inside decoded payloads or zero-width obfuscation around cues.
    if mismatch and _OBFUSCATED_MARKER.search(final_text):
        hard_signal = True

    return NormalizationResult(
        normalized_text=final_text,
        mismatch=mismatch,
        hard_signal=hard_signal,
        techniques=techniques,
        decoded_payloads=decoded_payloads,
        offset_map=offset_map,
        direct_char_map=base_map,
        truncated=truncated,
    )


def normalize_text(text: str, depth: int = 3) -> tuple[str, bool]:
    """Backwards-compatible wrapper returning ``(normalized_text, mismatch)``."""
    res = normalize_with_offsets(text, depth=depth)
    return res.normalized_text, res.mismatch


def describe_obfuscation(text: str) -> list[str]:
    """Identify specific obfuscation or encoding techniques present in text."""
    return normalize_with_offsets(text, depth=3).techniques
