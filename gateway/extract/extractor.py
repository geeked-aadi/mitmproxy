import io
import json
import os
import re
import tarfile
import zipfile
from pathlib import PurePosixPath
from typing import Any

from .normalizer import normalize_text

MAX_TOTAL = 25 * 1024 * 1024
MAX_FILE = 10 * 1024 * 1024
MAX_DEPTH = 3

class Extracted:
    def __init__(self, text: str = "", scanned: bool = True, reason: str = "", sections: dict[str, str] | None = None):
        self.text = text
        self.scanned = scanned
        self.reason = reason
        self.sections = sections or {}

    @property
    def mismatch(self) -> bool:
        norm, mismatch = normalize_text(self.text)
        return mismatch

    def normalized(self) -> tuple[str, bool]:
        return normalize_text(self.text)


def extract_bytes(name: str, mime: str, data: bytes) -> Extracted:
    if len(data) > MAX_FILE:
        return Extracted(scanned=False, reason="uploaded file exceeds size cap")
    lower = name.lower()
    try:
        if lower.endswith(".pdf") or mime == "application/pdf":
            return _pdf(data)
        if lower.endswith(".docx") or mime in ("application/vnd.openxmlformats-officedocument.wordprocessingml.document",):
            return _docx(data)
        if lower.endswith(".ipynb") or mime == "application/x-ipynb+json":
            return _notebook(data)
        if lower.endswith((".zip", ".tar", ".tgz", ".tar.gz")):
            return _archive(data, lower)
        if mime.startswith("image/") or lower.endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tiff", ".webp")):
            return _image(data)
        if lower.endswith((".py", ".js", ".ts", "tsx", ".jsx", ".java", ".c", ".cpp", ".h", ".cs", ".go", ".rs", ".rb", ".php", ".sh")):
            return _source(data.decode("utf-8", "replace"), lower)
        return _plain(data)
    except Exception as exc:
        return Extracted(scanned=False, reason=f"unable to extract {name}: {type(exc).__name__}")


def _plain(data: bytes) -> Extracted:
    text = data.decode("utf-8", "replace")
    if b"\x00" in data:
        return Extracted(scanned=False, reason="binary or unreadable text file")
    return Extracted(text=text)


def _pdf(data: bytes) -> Extracted:
    parts: list[str] = []
    sections: dict[str, str] = {}
    suspicious_white: list[str] = []
    metadata: list[str] = []
    annotations: list[str] = []
    try:
        import fitz
        doc = fitz.open(stream=data, filetype="pdf")
        if doc.is_encrypted:
            return Extracted(scanned=False, reason="encrypted PDF", sections={"pdf":"encrypted"})
        for page in doc:
            for block in page.get_text("dict")["blocks"]:
                for line in block.get("lines", []):
                    for span in line.get("spans", []):
                        txt = span.get("text", "")
                        size = float(span.get("size", 12))
                        color = span.get("color", 0)
                        if txt:
                            parts.append(txt)
                            if size < 4:
                                suspicious_white.append(txt)
                            # Light/near-white text is suspicious; black=0 and white=16777215.
                            if color > 14500000:
                                suspicious_white.append(txt)
            pix = page.get_pixmap(matrix=fitz.Matrix(1.5, 1.5), alpha=False)
            try:
                import pytesseract
                from PIL import Image
                image = Image.open(io.BytesIO(pix.tobytes("png")))
                ocr = pytesseract.image_to_string(image)
                if ocr.strip(): parts.append(ocr)
            except Exception:
                pass
            for annot in page.annots() or []:
                info = annot.info or {}
                annotations.append(str(info.get("content", "") or info.get("title", "") or ""))
        try:
            metadata = [f"{k}={v}" for k, v in doc.metadata.items() if v]
        except Exception:
            pass
        text = "\n".join(parts)
        if suspicious_white:
            sections["hidden_or_tiny"] = "\n".join(suspicious_white)
            text += "\n[HIDDEN_OR_TINY]\n" + sections["hidden_or_tiny"]
        if annotations:
            sections["annotations"] = "\n".join(annotations)
            text += "\n[ANNOTATION]\n" + sections["annotations"]
        if metadata:
            sections["metadata"] = "\n".join(metadata)
            text += "\n[METADATA]\n" + sections["metadata"]
        return Extracted(text=text, sections=sections)
    except Exception:
        try:
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(data))
            if reader.is_encrypted:
                return Extracted(scanned=False, reason="encrypted PDF")
            text = "\n".join((p.extract_text() or "") for p in reader.pages)
            return Extracted(text=text)
        except Exception as exc:
            return Extracted(scanned=False, reason=f"unreadable PDF: {type(exc).__name__}")


def _docx(data: bytes) -> Extracted:
    from docx import Document
    doc = Document(io.BytesIO(data))
    parts = []
    hidden = []
    comments = []
    for p in doc.paragraphs:
        parts.append(p.text)
        for run in p.runs:
            if run.font.hidden:
                hidden.append(run.text)
    for table in doc.tables:
        for row in table.rows:
            parts.append(" | ".join(cell.text for cell in row.cells))
    try:
        for c in doc.comments:
            comments.append(c.text)
    except Exception:
        pass
    text = "\n".join(parts)
    sections = {}
    if hidden:
        sections["hidden"] = "\n".join(hidden); text += "\n[HIDDEN]\n" + sections["hidden"]
    if comments:
        sections["comments"] = "\n".join(comments); text += "\n[COMMENT]\n" + sections["comments"]
    return Extracted(text=text, sections=sections)


def _source(text: str, name: str) -> Extracted:
    code_lines = []
    comments = []
    strings = []
    try:
        import tokenize
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                comments.append(tok.string)
            elif tok.type == tokenize.STRING:
                strings.append(tok.string)
            elif tok.type not in (tokenize.ENCODING, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
                code_lines.append(tok.string)
    except Exception:
        code_lines.append(text)
    all_text = text
    sections = {"executable": " ".join(code_lines), "comments": "\n".join(comments), "strings": "\n".join(strings)}
    return Extracted(text=all_text, sections=sections)


def _notebook(data: bytes) -> Extracted:
    obj = json.loads(data.decode("utf-8", "replace"))
    parts = []
    sections = {"cells":"", "outputs":""}
    cell_text = []
    output_text = []
    for cell in obj.get("cells", []):
        cell_text.extend(cell.get("source", []) if isinstance(cell.get("source"), list) else [cell.get("source", "")])
        for output in cell.get("outputs", []):
            if isinstance(output, dict):
                if "text" in output:
                    value = output["text"]
                    output_text.append("".join(value) if isinstance(value, list) else str(value))
                data = output.get("data", {})
                if isinstance(data, dict):
                    output_text.extend(str(v) for v in data.values())
    sections["cells"] = "\n".join(cell_text)
    sections["outputs"] = "\n".join(output_text)
    return Extracted(text=sections["cells"] + "\n" + sections["outputs"], sections=sections)


def _archive(data: bytes, name: str) -> Extracted:
    parts = []
    total = 0
    seen = 0
    if name.endswith(".zip"):
        archive = zipfile.ZipFile(io.BytesIO(data))
        names = archive.namelist()
        opener = lambda n: archive.read(n)
    else:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*" )
        names = [m.name for m in archive.getmembers() if m.isfile()]
        opener = lambda n: archive.extractfile(n).read()
    try:
        for member in names:
            seen += 1
            if seen > 100:
                return Extracted(scanned=False, reason="archive contains too many entries")
            if PurePosixPath(member).parts.count(".."):
                continue
            if member.lower().endswith((".jpg", ".png", ".jpeg", ".gif", ".bmp", ".tiff", ".webp")):
                continue
            payload = opener(member)
            total += len(payload)
            if total > MAX_TOTAL:
                return Extracted(scanned=False, reason="archive extracted size exceeds limit")
            nested = PurePosixPath(member)
            if nested.suffix.lower() in (".zip", ".tar", ".tgz"):
                nested_result = _archive(payload, nested.name)
                if not nested_result.scanned:
                    return nested_result
                parts.append(nested_result.text)
            else:
                parts.append(payload.decode("utf-8", "replace")[:MAX_FILE])
        return Extracted(text="\n".join(parts))
    finally:
        try: archive.close()
        except Exception: pass


def _image(data: bytes) -> Extracted:
    try:
        import pytesseract
        from PIL import Image
        image = Image.open(io.BytesIO(data))
        return Extracted(text=pytesseract.image_to_string(image))
    except Exception as exc:
        return Extracted(scanned=False, reason=f"unable to OCR image: {type(exc).__name__}")
