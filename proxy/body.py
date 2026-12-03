"""HTTP body buffering, decompression (gzip, brotli, chunked), and binary-safe multipart parsing."""

from __future__ import annotations

import email.parser
import email.policy
import gzip
import json
import re
import zlib
from dataclasses import dataclass
from typing import Any

import brotli
from mitmproxy import http

try:
    import zstandard as _zstd  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional if stdlib/mitmproxy handles zstd
    _zstd = None


@dataclass(slots=True, frozen=True)
class MultipartPart:
    """Single decoded part from a multipart/form-data payload."""

    field_name: str
    filename: str | None
    content_type: str
    data: bytes


def decode_chunked_body(raw: bytes) -> bytes:
    """Decode HTTP/1.1 chunked transfer framing if present; return raw unchanged otherwise.

    Mitmproxy's live HTTP stack already de-chunks request bodies before calling hooks,
    while captured raw payloads or test fixtures may retain chunk framing.
    """
    if not raw:
        return b""

    pos = 0
    out = bytearray()
    total = len(raw)

    while pos < total:
        line_end = raw.find(b"\r\n", pos)
        if line_end == -1:
            return raw
        size_line = raw[pos:line_end].split(b";", 1)[0].strip()
        if not size_line:
            return raw
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            return raw
        if chunk_size < 0:
            return raw
        pos = line_end + 2
        if chunk_size == 0:
            if raw[pos:] in (b"", b"\r\n") or raw.endswith(b"\r\n\r\n") or raw[pos:].startswith(b"\r\n"):
                return bytes(out)
            # Trailers followed by CRLFCRLF
            if b"\r\n\r\n" in raw[pos - 2 :]:
                return bytes(out)
            return bytes(out)
        if pos + chunk_size + 2 > total:
            return raw
        if raw[pos + chunk_size : pos + chunk_size + 2] != b"\r\n":
            return raw
        out.extend(raw[pos : pos + chunk_size])
        pos += chunk_size + 2

    return raw


def _decompress_single(data: bytes, encoding: str) -> bytes:
    """Decompress bytes for a single Content-Encoding token."""
    enc = encoding.lower().strip()
    if not enc or enc in ("identity", "none"):
        return data
    if enc == "gzip":
        try:
            return gzip.decompress(data)
        except OSError:
            return zlib.decompressobj(47).decompress(data)
    if enc == "deflate":
        try:
            return zlib.decompress(data)
        except zlib.error:
            return zlib.decompress(data, -zlib.MAX_WBITS)
    if enc == "br":
        return brotli.decompress(data)
    if enc == "zstd" and _zstd is not None:
        return _zstd.ZstdDecompressor().decompress(data)
    raise ValueError(f"Unsupported Content-Encoding: {encoding}")


def decode_request_body(request: http.Request) -> bytes:
    """Return full decoded request bytes without mutating the original Request object."""
    raw = request.raw_content
    if raw is None:
        return b""

    te = request.headers.get("transfer-encoding", "").lower()
    data = decode_chunked_body(raw) if "chunked" in te else raw

    ce_header = request.headers.get("content-encoding", "").strip()
    if not ce_header:
        return data

    # Fast path using mitmproxy's built-in decoder if transfer-encoding didn't block it
    if data is raw:
        try:
            decoded = request.get_content(strict=True)
            if decoded is not None:
                return decoded
        except ValueError:
            pass

    encodings = [part.strip() for part in ce_header.split(",") if part.strip()]
    current = data
    for enc in reversed(encodings):
        current = _decompress_single(current, enc)
    return current


def decode_response_body(response: http.Response) -> bytes:
    """Return decoded response bytes without mutating the original Response object."""
    raw = response.raw_content
    if raw is None:
        return b""
    try:
        decoded = response.get_content(strict=True)
        if decoded is not None:
            return decoded
    except ValueError:
        pass
    ce_header = response.headers.get("content-encoding", "").strip()
    if not ce_header:
        return raw
    current = raw
    for enc in reversed([part.strip() for part in ce_header.split(",") if part.strip()]):
        current = _decompress_single(current, enc)
    return current


def parse_json_body(request: http.Request) -> Any:
    """Decode and parse a JSON request body, raising ValueError on failure."""
    raw = decode_request_body(request)
    if not raw:
        raise ValueError("Empty JSON request body")
    return json.loads(raw.decode("utf-8"))


_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^;\s]+))', re.IGNORECASE)


def extract_multipart_boundary(content_type: str) -> bytes | None:
    """Extract the boundary bytes from a Content-Type header."""
    if "multipart/" not in content_type.lower():
        return None
    match = _BOUNDARY_RE.search(content_type)
    if not match:
        return None
    boundary_str = match.group(1) or match.group(2)
    return boundary_str.encode("latin-1")


def parse_multipart_body(content_type: str, body: bytes) -> list[MultipartPart]:
    """Parse multipart/form-data preserving exact binary payload bytes and filenames."""
    boundary = extract_multipart_boundary(content_type)
    if not boundary or not body:
        return []

    delimiter = b"--" + boundary
    sections = body.split(delimiter)
    if len(sections) < 2:
        return []

    header_parser = email.parser.BytesParser(policy=email.policy.default)
    parts: list[MultipartPart] = []

    for section in sections[1:]:
        if section.startswith(b"--"):
            break
        if section.startswith(b"\r\n"):
            section = section[2:]
        elif section.startswith(b"\n"):
            section = section[1:]

        sep_idx = section.find(b"\r\n\r\n")
        sep_len = 4
        if sep_idx == -1:
            sep_idx = section.find(b"\n\n")
            sep_len = 2
        if sep_idx == -1:
            continue

        raw_headers = section[:sep_idx]
        payload = section[sep_idx + sep_len :]
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        elif payload.endswith(b"\n"):
            payload = payload[:-1]

        msg = header_parser.parsebytes(raw_headers + b"\r\n\r\n")
        field_name = msg.get_param("name", header="content-disposition") or ""
        filename = msg.get_param("filename", header="content-disposition")
        part_ct = msg.get_content_type() or "application/octet-stream"
        parts.append(
            MultipartPart(
                field_name=str(field_name),
                filename=str(filename) if filename is not None else None,
                content_type=str(part_ct),
                data=payload,
            )
        )

    return parts
