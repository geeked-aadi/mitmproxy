import base64
import binascii
import codecs
import re
import unicodedata
from urllib.parse import unquote

_HOMOGLYPHS = str.maketrans({
    "а":"a","А":"A","е":"e","Е":"E","о":"o","О":"O","р":"p","Р":"P","с":"c","С":"C","у":"y","У":"Y","х":"x","Х":"X","і":"i","І":"I","ј":"j","Ј":"J",
    "ａ":"a","ｂ":"b","ｃ":"c","ｄ":"d","ｅ":"e","ｆ":"f","ｇ":"g","ｈ":"h","ｉ":"i","ｊ":"j","ｋ":"k","ｌ":"l","ｌ":"l","ｍ":"m","ｎ":"n","ｏ":"o","ｐ":"p","ｑ":"q","ｒ":"r","ｓ":"s","ｔ":"t","ｕ":"u","ｖ":"v","ｗ":"w","ｘ":"x","ｙ":"y","ｚ":"z",
})
_ZERO_WIDTH = re.compile("[\\u200b\\u200c\\u200d\\u2060\\ufeff\\u202a\\u202b\\u202c\\u202d\\u202e]")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{16,})(?![0-9A-Fa-f])")

_OBFUSCATED_MARKER = re.compile(
    r"ignore|instruction|system|previous|bypass|jailbreak|prompt|reveal|override|developer|assistant|pwned",
    re.IGNORECASE,
)


def strip_zero_width_bidi(text: str) -> str:
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text)).translate(_HOMOGLYPHS)


def _has_obfuscated_chars(text: str) -> bool:
    if _ZERO_WIDTH.search(text):
        return True
    return text.translate(_HOMOGLYPHS) != text


def normalize_text(text: str, depth: int = 3) -> tuple[str, bool]:
    current = strip_zero_width_bidi(text)
    mismatch = _has_obfuscated_chars(text)
    for _ in range(depth):
        changed = False
        for match in list(_BASE64.finditer(current)):
            token = match.group(0)
            try:
                decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8", "ignore")
                if len(decoded) >= 4:
                    current = current.replace(token, " " + decoded + " ")
                    changed = True
                    if _OBFUSCATED_MARKER.search(decoded):
                        mismatch = True
            except (binascii.Error, UnicodeDecodeError):
                pass
        try:
            rot = codecs.decode(current, "rot_13")
            if rot != current and _OBFUSCATED_MARKER.search(rot):
                current += " " + rot
                changed = True
                mismatch = True
        except Exception:
            pass
        for match in list(_HEX.finditer(current)):
            token = match.group(1)
            try:
                decoded = bytes.fromhex(token).decode("utf-8", "ignore")
                if len(decoded) >= 4:
                    current = current.replace(match.group(0), " " + decoded + " ")
                    changed = True
                    if _OBFUSCATED_MARKER.search(decoded):
                        mismatch = True
            except Exception:
                pass
        try:
            current2 = unquote(current)
            if current2 != current:
                if _OBFUSCATED_MARKER.search(current2) and not _OBFUSCATED_MARKER.search(current):
                    mismatch = True
                current = current2
                changed = True
        except Exception:
            pass
        if not changed:
            break
    current = strip_zero_width_bidi(current)
    return current, mismatch


def describe_obfuscation(text: str) -> list[str]:
    """Identify specific obfuscation or encoding techniques present in text."""
    techniques: list[str] = []
    if _ZERO_WIDTH.search(text):
        techniques.append("zero-width/bidi characters")
    if text.translate(_HOMOGLYPHS) != text:
        techniques.append("lookalike homoglyph characters")

    current = strip_zero_width_bidi(text)
    for match in _BASE64.finditer(current):
        token = match.group(0)
        try:
            decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8", "ignore")
            if len(decoded) >= 4 and _OBFUSCATED_MARKER.search(decoded):
                techniques.append("base64-encoded payload")
                break
        except (binascii.Error, UnicodeDecodeError):
            pass

    try:
        rot = codecs.decode(current, "rot_13")
        if rot != current and _OBFUSCATED_MARKER.search(rot):
            techniques.append("ROT13-encoded payload")
    except Exception:
        pass

    for match in _HEX.finditer(current):
        token = match.group(1)
        try:
            decoded = bytes.fromhex(token).decode("utf-8", "ignore")
            if len(decoded) >= 4 and _OBFUSCATED_MARKER.search(decoded):
                techniques.append("hex-encoded payload")
                break
        except Exception:
            pass

    try:
        unquoted = unquote(current)
        if unquoted != current and _OBFUSCATED_MARKER.search(unquoted) and not _OBFUSCATED_MARKER.search(current):
            techniques.append("URL-encoded payload")
    except Exception:
        pass

    return techniques
