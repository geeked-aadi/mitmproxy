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

def strip_zero_width_bidi(text: str) -> str:
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text)).translate(_HOMOGLYPHS)

def normalize_text(text: str, depth: int = 3) -> tuple[str, bool]:
    original = text
    current = strip_zero_width_bidi(text)
    mismatch = current != original
    for _ in range(depth):
        changed = False
        for match in list(_BASE64.finditer(current)):
            token = match.group(0)
            try:
                decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8", "ignore")
                if len(decoded) >= 4:
                    current = current.replace(token, " " + decoded + " "); changed = True
            except (binascii.Error, UnicodeDecodeError):
                pass
        try:
            rot = codecs.decode(current, "rot_13")
            if rot != current:
                # Only add ROT13 candidates that contain known instruction markers.
                if re.search(r"ignore|instructions|system|previous|bypass|jailbreak", rot, re.I):
                    current += " " + rot; changed = True
        except Exception:
            pass
        for match in list(_HEX.finditer(current)):
            token = match.group(1)
            try:
                decoded = bytes.fromhex(token).decode("utf-8", "ignore")
                if len(decoded) >= 4:
                    current = current.replace(match.group(0), " " + decoded + " "); changed = True
            except Exception:
                pass
        try:
            current2 = unquote(current)
            if current2 != current:
                current = current2; changed = True
        except Exception:
            pass
        if not changed:
            break
    current = strip_zero_width_bidi(current)
    return current, mismatch or current != original
