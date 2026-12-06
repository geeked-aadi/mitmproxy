"""Windows-safe content extractors exposing visible, hidden, metadata, comment, and OCR segments."""

from __future__ import annotations

from html.parser import HTMLParser
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tempfile
from typing import Any
import zipfile

from gateway.detection_config import ExtractSectionConfig, load_detection_config
from .normalizer import NormalizationResult, normalize_text, normalize_with_offsets

MAX_TOTAL = 25 * 1024 * 1024
MAX_FILE = 10 * 1024 * 1024
MAX_DEPTH = 3

_WINDOWS_TESSERACT_CANDIDATES: tuple[Path, ...] = (
    Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"),
    Path(r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"),
)

_CODE_EXTS = frozenset(
    {
        ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".c", ".cpp", ".h", ".hpp",
        ".cs", ".go", ".rs", ".rb", ".php", ".sh", ".ps1",
    }
)
_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tiff", ".tif", ".webp"})
_ARCHIVE_EXTS = frozenset({".zip", ".tar", ".tgz", ".tar.gz"})


class Extracted:
    """Extracted document text and separately labeled segments."""

    def __init__(
        self,
        text: str = "",
        scanned: bool = True,
        reason: str = "",
        sections: dict[str, str] | None = None,
        file_type: str = "text",
    ) -> None:
        self.text = text
        self.scanned = scanned
        self.reason = reason
        self.sections = sections or {}
        self.file_type = file_type

    @property
    def mismatch(self) -> bool:
        _, mismatch = normalize_text(self.text)
        return mismatch

    def normalized(self) -> tuple[str, bool]:
        return normalize_text(self.text)

    def normalize_full(self, *, max_decoded_chars: int = 512 * 1024, depth: int = 3) -> NormalizationResult:
        return normalize_with_offsets(self.text, depth=depth, max_decoded_chars=max_decoded_chars)


def resolve_tesseract_cmd(cfg: ExtractSectionConfig | None = None) -> str | None:
    """Resolve Tesseract executable path from config, env, PATH, or standard Windows install paths."""
    configured = (cfg.tesseract_cmd if cfg else "") or os.getenv("TESSERACT_CMD", "")
    if configured.strip():
        cand = Path(configured.strip())
        if cand.is_file():
            return str(cand)
    found = shutil.which("tesseract")
    if found:
        return found
    for win_path in _WINDOWS_TESSERACT_CANDIDATES:
        if win_path.is_file():
            return str(win_path)
    return None


def _resolve_temp_dir(cfg: ExtractSectionConfig | None = None) -> Path | None:
    raw = (cfg.temp_dir if cfg else "") or os.getenv("GATEWAY_TEMP_DIR", "")
    if not raw.strip():
        return None
    path = Path(raw.strip())
    path.mkdir(parents=True, exist_ok=True)
    return path


def _get_ocr_tools(cfg: ExtractSectionConfig | None = None) -> tuple[Any, Any, str] | None:
    cmd = resolve_tesseract_cmd(cfg)
    if not cmd:
        return None
    try:
        import pytesseract
        from PIL import Image

        pytesseract.pytesseract.tesseract_cmd = cmd
        return pytesseract, Image, cmd
    except Exception:
        return None


def detect_file_type(name: str, mime: str, data: bytes) -> str:
    """Windows-safe file-type sniffing using magic bytes first, then extension and MIME."""
    lower = (name or "").lower().strip()
    mime_low = (mime or "").lower().split(";")[0].strip()

    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM")):
        return "image"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "image"
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = set(zf.namelist())
                if "word/document.xml" in names or "[Content_Types].xml" in names and any(
                    n.startswith("word/") for n in names
                ):
                    return "docx"
        except Exception:
            pass
        if lower.endswith(".docx") or "wordprocessingml" in mime_low:
            return "docx"
        return "archive_zip"
    if data.startswith(b"\x1f\x8b") or (len(data) > 262 and data[257:262] == b"ustar"):
        return "archive_tar"

    if lower.endswith(".pdf") or mime_low == "application/pdf":
        return "pdf"
    if lower.endswith(".docx") or mime_low == "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
        return "docx"
    if lower.endswith(".ipynb") or mime_low == "application/x-ipynb+json":
        return "notebook"
    if lower.endswith(".zip") or mime_low == "application/zip":
        return "archive_zip"
    if lower.endswith((".tar", ".tgz", ".tar.gz")) or mime_low in ("application/x-tar", "application/gzip"):
        return "archive_tar"
    if mime_low.startswith("image/") or any(lower.endswith(ext) for ext in _IMAGE_EXTS):
        return "image"
    if lower.endswith((".html", ".htm")) or mime_low == "text/html":
        return "html"
    if lower.endswith(".md") or mime_low == "text/markdown":
        return "markdown"
    if any(lower.endswith(ext) for ext in _CODE_EXTS):
        return "code"
    if lower.endswith((".json", ".yaml", ".yml", ".csv", ".txt", ".log", ".xml")):
        return "text"
    return "text"


def extract_bytes(
    name: str,
    mime: str,
    data: bytes,
    *,
    cfg: ExtractSectionConfig | None = None,
    _depth: int = 0,
) -> Extracted:
    """Extract text and labeled segments from uploaded bytes using Windows-safe libraries."""
    ecfg = cfg or load_detection_config().extract
    if len(data) > ecfg.max_file_bytes:
        return Extracted(scanned=False, reason="uploaded file exceeds size cap")
    ftype = detect_file_type(name, mime, data)
    try:
        if ftype == "pdf":
            return _pdf(data, ecfg)
        if ftype == "docx":
            return _docx(data)
        if ftype == "notebook":
            return _notebook(data)
        if ftype == "archive_zip":
            return _archive(data, ".zip", ecfg, depth=_depth)
        if ftype == "archive_tar":
            return _archive(data, ".tar.gz", ecfg, depth=_depth)
        if ftype == "image":
            return _image(data, ecfg)
        if ftype == "html":
            return _html(data.decode("utf-8", "replace"))
        if ftype == "markdown":
            return _markdown(data.decode("utf-8", "replace"))
        if ftype == "code":
            return _source(data.decode("utf-8", "replace"), name.lower())
        return _plain(data)
    except Exception as exc:
        return Extracted(scanned=False, reason=f"unable to extract {name}: {type(exc).__name__}", file_type=ftype)


def _plain(data: bytes) -> Extracted:
    if b"\x00" in data:
        return Extracted(scanned=False, reason="binary or unreadable text file", file_type="binary")
    text = data.decode("utf-8", "replace")
    return Extracted(text=text, sections={"visible": text} if text.strip() else {}, file_type="text")


def _markdown(text: str) -> Extracted:
    comments = [m.group(1).strip() for m in re.finditer(r"<!--([\s\S]{1,8192}?)-->", text) if m.group(1).strip()]
    sections: dict[str, str] = {}
    if text.strip():
        sections["visible"] = text
    if comments:
        sections["comments"] = "\n".join(comments)
    return Extracted(text=text, sections=sections, file_type="markdown")


class _HiddenAwareHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.comments: list[str] = []
        self._hidden_depth = 0
        self._hidden_stack: list[bool] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in ("script", "style"):
            self._skip_depth += 1
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "").lower().replace(" ", "")
        is_hidden = (
            "hidden" in attr_map
            or "display:none" in style
            or "visibility:hidden" in style
            or "opacity:0" in style
            or "font-size:0" in style
            or "color:#fff" in style
            or "color:white" in style
            or "color:rgb(255,255,255)" in style
        )
        self._hidden_stack.append(is_hidden)
        if is_hidden:
            self._hidden_depth += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
        if self._hidden_stack:
            was_hidden = self._hidden_stack.pop()
            if was_hidden and self._hidden_depth > 0:
                self._hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0 or not data.strip():
            return
        if self._hidden_depth > 0:
            self.hidden.append(data.strip())
        else:
            self.visible.append(data.strip())

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.comments.append(data.strip())


def _html(text: str) -> Extracted:
    parser = _HiddenAwareHtmlParser()
    parser.feed(text)
    parser.close()
    sections: dict[str, str] = {}
    vis = "\n".join(parser.visible)
    if vis.strip():
        sections["visible"] = vis
    if parser.hidden:
        sections["hidden_or_tiny"] = "\n".join(parser.hidden)
    if parser.comments:
        sections["comments"] = "\n".join(parser.comments)
    combined = "\n".join(part for part in (vis, sections.get("hidden_or_tiny", ""), sections.get("comments", "")) if part)
    return Extracted(text=combined or text, sections=sections, file_type="html")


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


def _ocr_pil_image(pytesseract: Any, image: Any, temp_dir: Path | None) -> str:
    """Run pytesseract on a PIL Image, keeping any temporary files inside configured temp_dir."""
    if temp_dir is not None:
        with tempfile.TemporaryDirectory(dir=str(temp_dir)) as tmp_sub:
            prev_tmp = os.environ.get("TMP")
            prev_temp = os.environ.get("TEMP")
            os.environ["TMP"] = tmp_sub
            os.environ["TEMP"] = tmp_sub
            try:
                return str(pytesseract.image_to_string(image) or "")
            finally:
                if prev_tmp is None:
                    os.environ.pop("TMP", None)
                else:
                    os.environ["TMP"] = prev_tmp
                if prev_temp is None:
                    os.environ.pop("TEMP", None)
                else:
                    os.environ["TEMP"] = prev_temp
    return str(pytesseract.image_to_string(image) or "")


def _pdf(data: bytes, cfg: ExtractSectionConfig) -> Extracted:
    parts: list[str] = []
    sections: dict[str, str] = {}
    suspicious_white: list[str] = []
    metadata: list[str] = []
    annotations: list[str] = []
    ocr_parts: list[str] = []
    _SKIP_META_KEYS = {"/Producer", "/Creator", "/CreationDate", "/ModDate", "/Trapped", "producer", "creator", "creationDate", "modDate", "trapped"}
    _SKIP_META_VALS = {"", "anonymous", "unspecified", "untitled", "/False"}
    ocr_tools = _get_ocr_tools(cfg)
    temp_dir = _resolve_temp_dir(cfg)

    try:
        try:
            import pymupdf  # PyMuPDF >= 1.24 preferred import without deprecation warning
        except ImportError:
            import fitz as pymupdf  # type: ignore[no-redef]

        doc = pymupdf.open(stream=data, filetype="pdf")
        if doc.is_encrypted:
            return Extracted(scanned=False, reason="encrypted PDF", sections={"pdf": "encrypted"}, file_type="pdf")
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
                            if color > 14500000:
                                suspicious_white.append(txt)
            if ocr_tools is not None and page_text_len < 20 and ocr_pages < cfg.ocr_max_pages:
                ocr_pages += 1
                try:
                    pytesseract, Image, _ = ocr_tools
                    pix = page.get_pixmap(matrix=pymupdf.Matrix(1.5, 1.5), alpha=False)
                    image = Image.open(io.BytesIO(pix.tobytes("png")))
                    ocr = _ocr_pil_image(pytesseract, image, temp_dir)
                    if ocr.strip():
                        ocr_parts.append(ocr)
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
                return Extracted(scanned=False, reason="encrypted PDF", sections={"pdf": "encrypted"}, file_type="pdf")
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
            return Extracted(scanned=False, reason=f"unreadable PDF: {type(exc).__name__}", file_type="pdf")

    text = "\n".join(parts)
    if text.strip():
        sections["visible"] = text
    if ocr_parts:
        sections["ocr"] = "\n".join(ocr_parts)
    if suspicious_white:
        sections["hidden_or_tiny"] = "\n".join(suspicious_white)
        text += "\n" + sections["hidden_or_tiny"]
    if annotations:
        sections["annotations"] = "\n".join(annotations)
        text += "\n" + sections["annotations"]
    if metadata:
        sections["metadata"] = "\n".join(metadata)
        text += "\n" + sections["metadata"]
    return Extracted(text=text, sections=sections, file_type="pdf")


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
    return Extracted(text=text, sections=sections, file_type="docx")


def _source(text: str, name: str) -> Extracted:
    code_lines: list[str] = []
    comments: list[str] = []
    strings: list[str] = []
    if name.endswith(".py"):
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
    else:
        # Linear-time extraction of C/JS/shell comments and string literals for non-Python code.
        for m in re.finditer(r"//[^\n]*|/\*[\s\S]{0,8192}?\*/|#[^\n]*", text):
            comments.append(m.group(0))
        for m in re.finditer(r'"(?:\\.|[^"\\\n]){1,2048}"|\'(?:\\.|[^\'\\\n]){1,2048}\'|`(?:\\.|[^`\\]){1,2048}`', text):
            lit = m.group(0)
            prose_only = re.sub(r"\$\{[^}]*\}", " ", lit)
            alpha_words = re.findall(r"[A-Za-z]{2,}", prose_only)
            if len(alpha_words) >= 4:
                strings.append(lit)
        stripped = re.sub(r"//[^\n]*|/\*[\s\S]{0,8192}?\*/|#[^\n]*", " ", text)
        if stripped.strip():
            code_lines.append(stripped)

    sections: dict[str, str] = {}
    if code_lines:
        sections["executable"] = " ".join(code_lines)
    if comments:
        sections["comments"] = "\n".join(comments)
    if strings:
        sections["strings"] = "\n".join(strings)
    return Extracted(text=text, sections=sections, file_type="code")


def _notebook(data: bytes) -> Extracted:
    obj = json.loads(data.decode("utf-8", "replace"))
    sections = {"cells": "", "outputs": ""}
    cell_text: list[str] = []
    output_text: list[str] = []
    for cell in obj.get("cells", []):
        src = cell.get("source", [])
        cell_text.extend(src if isinstance(src, list) else [str(src)])
        for output in cell.get("outputs", []):
            if isinstance(output, dict):
                if "text" in output:
                    value = output["text"]
                    output_text.append("".join(value) if isinstance(value, list) else str(value))
                odata = output.get("data", {})
                if isinstance(odata, dict):
                    output_text.extend(str(v) for v in odata.values())
    sections["cells"] = "\n".join(cell_text)
    sections["outputs"] = "\n".join(output_text)
    return Extracted(text=sections["cells"] + "\n" + sections["outputs"], sections=sections, file_type="notebook")


def _archive(data: bytes, name: str, cfg: ExtractSectionConfig, *, depth: int = 0) -> Extracted:
    if depth >= cfg.max_archive_depth:
        return Extracted(scanned=False, reason="archive exceeds max nesting depth", file_type="archive")
    parts: list[str] = []
    merged_sections: dict[str, list[str]] = {}
    total = 0
    seen = 0
    if name.endswith(".zip"):
        archive = zipfile.ZipFile(io.BytesIO(data))
        names = archive.namelist()
        opener = lambda n: archive.read(n)
    else:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        names = [m.name for m in archive.getmembers() if m.isfile()]
        opener = lambda n: archive.extractfile(n).read()  # type: ignore[union-attr]
    try:
        for member in names:
            seen += 1
            if seen > cfg.max_archive_entries:
                return Extracted(scanned=False, reason="archive contains too many entries", file_type="archive")
            if PurePosixPath(member).parts.count("..") or member.startswith(("/", "\\")):
                continue
            payload = opener(member)
            total += len(payload)
            if total > cfg.max_archive_total_bytes:
                return Extracted(scanned=False, reason="archive extracted size exceeds limit", file_type="archive")
            nested = PurePosixPath(member)
            if nested.suffix.lower() in (".zip", ".tar", ".tgz"):
                nested_result = _archive(payload, nested.name, cfg, depth=depth + 1)
                if not nested_result.scanned:
                    return nested_result
                parts.append(nested_result.text)
                for sk, sv in nested_result.sections.items():
                    if sv:
                        merged_sections.setdefault(sk, []).append(sv)
            else:
                sub = extract_bytes(nested.name, "", payload, cfg=cfg, _depth=depth + 1)
                if not sub.scanned and sub.file_type == "binary":
                    continue
                if not sub.scanned:
                    return sub
                if sub.text:
                    parts.append(sub.text)
                for sk, sv in sub.sections.items():
                    if sv:
                        merged_sections.setdefault(sk, []).append(sv)
        sections = {k: "\n".join(v) for k, v in merged_sections.items() if v}
        return Extracted(text="\n".join(parts), sections=sections, file_type="archive")
    finally:
        try:
            archive.close()
        except Exception:
            pass


def _image(data: bytes, cfg: ExtractSectionConfig) -> Extracted:
    ocr_tools = _get_ocr_tools(cfg)
    if ocr_tools is None:
        return Extracted(scanned=False, reason="unable to OCR image: tesseract unavailable", file_type="image")
    try:
        pytesseract, Image, _ = ocr_tools
        image = Image.open(io.BytesIO(data))
        txt = _ocr_pil_image(pytesseract, image, _resolve_temp_dir(cfg))
        return Extracted(text=txt, sections={"ocr": txt} if txt.strip() else {}, file_type="image")
    except Exception as exc:
        return Extracted(scanned=False, reason=f"unable to OCR image: {type(exc).__name__}", file_type="image")
