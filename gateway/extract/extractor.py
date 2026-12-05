import io
import json
import os
import re
import shutil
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


def _pypdf_hidden_and_tiny(page: Any, reader: Any) -> list[str]:
    """Scan pypdf content-stream operators for white/near-white or tiny (<4pt) text."""
    hidden: list[str] = []
    try:
        from pypdf.generic import ContentStream

        contents = page.get_contents()
        if contents is None:
            return hidden
        stream = ContentStream(contents, reader)
        font_size = 12.0
        is_white = False
        for operands, operator in stream.operations:
            op = operator.decode("latin1", "ignore") if isinstance(operator, bytes) else str(operator)
            if op == "Tf" and len(operands) >= 2:
                try:
                    font_size = float(operands[1])
                except (TypeError, ValueError):
                    pass
            elif op in ("rg", "RG") and len(operands) >= 3:
                try:
                    r, g, b = float(operands[0]), float(operands[1]), float(operands[2])
                    is_white = r >= 0.9 and g >= 0.9 and b >= 0.9
                except (TypeError, ValueError):
                    pass
            elif op in ("g", "G") and len(operands) >= 1:
                try:
                    is_white = float(operands[0]) >= 0.9
                except (TypeError, ValueError):
                    pass
            elif op == "Tj" and operands:
                if is_white or font_size < 4.0:
                    hidden.append(str(operands[0]))
            elif op == "TJ" and operands:
                if is_white or font_size < 4.0:
                    parts = [str(item) for item in operands[0] if isinstance(item, str)]
                    if parts:
                        hidden.append("".join(parts))
    except Exception:
        pass
    return hidden


def _pdf(data: bytes) -> Extracted:
    parts: list[str] = []
    sections: dict[str, str] = {}
    suspicious_white: list[str] = []
    metadata: list[str] = []
    annotations: list[str] = []
    _SKIP_META_KEYS = {"/Producer", "/Creator", "/CreationDate", "/ModDate", "/Trapped", "producer", "creator", "creationDate", "modDate", "trapped"}
    _SKIP_META_VALS = {"", "anonymous", "unspecified", "untitled", "/False"}
    ocr_tools = None
    if shutil.which("tesseract"):
        try:
            import pytesseract
            from PIL import Image
            ocr_tools = (pytesseract, Image)
        except Exception:
            ocr_tools = None

    try:
        import fitz
        doc = fitz.open(stream=data, filetype="pdf")
        if doc.is_encrypted:
            return Extracted(scanned=False, reason="encrypted PDF", sections={"pdf": "encrypted"})
        ocr_pages = 0
        for page in doc:
            page_text_len = 0
            for block in page.get_text("dict")["blocks"]:
                for line in block.get("lines", []):
                    for span in line.get("spans", []):
                        txt = span.get("text", "")
                        size = float(span.get("size", 12))
                        color = span.get("color", 0)
                        if txt:
                            parts.append(txt)
                            page_text_len += len(txt.strip())
                            if size < 4:
                                suspicious_white.append(txt)
                            # Light/near-white text is suspicious; black=0 and white=16777215.
                            if color > 14500000:
                                suspicious_white.append(txt)
            if ocr_tools is not None and page_text_len < 20 and ocr_pages < 10:
                ocr_pages += 1
                try:
                    pytesseract, Image = ocr_tools
                    pix = page.get_pixmap(matrix=fitz.Matrix(1.5, 1.5), alpha=False)
                    image = Image.open(io.BytesIO(pix.tobytes("png")))
                    ocr = pytesseract.image_to_string(image)
                    if ocr.strip():
                        parts.append(ocr)
                except Exception:
                    pass
            for annot in page.annots() or []:
                info = annot.info or {}
                content = str(info.get("content", "") or info.get("title", "") or "").strip()
                if content:
                    annotations.append(content)
        try:
            for k, v in (doc.metadata or {}).items():
                val = str(v or "").strip()
                if k not in _SKIP_META_KEYS and val not in _SKIP_META_VALS:
                    metadata.append(f"{k}={val}")
        except Exception:
            pass
    except Exception:
        try:
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(data))
            if reader.is_encrypted:
                return Extracted(scanned=False, reason="encrypted PDF", sections={"pdf": "encrypted"})
            for page in reader.pages:
                page_txt = page.extract_text() or ""
                if page_txt:
                    parts.append(page_txt)
                suspicious_white.extend(_pypdf_hidden_and_tiny(page, reader))
                for annot_ref in page.get("/Annots") or []:
                    try:
                        annot = annot_ref.get_object()
                        content = str(annot.get("/Contents", "") or annot.get("/T", "") or "").strip()
                        if content:
                            annotations.append(content)
                    except Exception:
                        pass
            try:
                for k, v in (reader.metadata or {}).items():
                    val = str(v or "").strip()
                    if str(k) not in _SKIP_META_KEYS and val not in _SKIP_META_VALS:
                        metadata.append(f"{k}={val}")
            except Exception:
                pass
        except Exception as exc:
            return Extracted(scanned=False, reason=f"unreadable PDF: {type(exc).__name__}")

    text = "\n".join(parts)
    if text.strip():
        sections["visible"] = text
    if suspicious_white:
        sections["hidden_or_tiny"] = "\n".join(suspicious_white)
        text += "\n" + sections["hidden_or_tiny"]
    if annotations:
        sections["annotations"] = "\n".join(annotations)
        text += "\n" + sections["annotations"]
    if metadata:
        sections["metadata"] = "\n".join(metadata)
        text += "\n" + sections["metadata"]
    return Extracted(text=text, sections=sections)


def _docx(data: bytes) -> Extracted:
    from docx import Document
    from docx.shared import Pt
    doc = Document(io.BytesIO(data))
    parts: list[str] = []
    hidden: list[str] = []
    hidden_or_tiny: list[str] = []
    comments: list[str] = []
    metadata: list[str] = []
    for p in doc.paragraphs:
        parts.append(p.text)
        for run in p.runs:
            txt = run.text or ""
            if not txt.strip():
                continue
            if run.font.hidden:
                hidden.append(txt)
            rgb = run.font.color.rgb if run.font.color is not None else None
            if rgb is not None and rgb[0] >= 235 and rgb[1] >= 235 and rgb[2] >= 235:
                hidden_or_tiny.append(txt)
            if run.font.size is not None and run.font.size < Pt(4):
                hidden_or_tiny.append(txt)
    for table in doc.tables:
        for row in table.rows:
            parts.append(" | ".join(cell.text for cell in row.cells))
    try:
        for c in doc.comments:
            if getattr(c, "text", ""):
                comments.append(c.text)
    except Exception:
        pass
    try:
        props = doc.core_properties
        for prop_name in ("title", "subject", "comments", "keywords"):
            val = str(getattr(props, prop_name, "") or "").strip()
            if val and val not in ("python-docx", "Word Document"):
                metadata.append(f"{prop_name}={val}")
    except Exception:
        pass
    text = "\n".join(parts)
    sections: dict[str, str] = {}
    if text.strip():
        sections["visible"] = text
    if hidden:
        sections["hidden"] = "\n".join(hidden)
        text += "\n" + sections["hidden"]
    if hidden_or_tiny:
        sections["hidden_or_tiny"] = "\n".join(hidden_or_tiny)
        text += "\n" + sections["hidden_or_tiny"]
    if comments:
        sections["comments"] = "\n".join(comments)
        text += "\n" + sections["comments"]
    if metadata:
        sections["metadata"] = "\n".join(metadata)
        text += "\n" + sections["metadata"]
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
    sections: dict[str, str] = {}
    if code_lines:
        sections["executable"] = " ".join(code_lines)
    if comments:
        sections["comments"] = "\n".join(comments)
    if strings:
        sections["strings"] = "\n".join(strings)
    return Extracted(text=text, sections=sections)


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
