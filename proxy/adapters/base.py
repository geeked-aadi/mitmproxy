"""Abstract adapter interface and shared helpers for per-site HTTP parsing and synthetic replies."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import urlparse

from mitmproxy import http

from proxy.body import decode_response_body
from proxy.models import ParsedRequest, ScanResponse, SiteName, VerdictDirective

if TYPE_CHECKING:
    from proxy.state import ConversationState


def get_client_ip(flow: http.HTTPFlow) -> str:
    """Extract normalized client IP address from a mitmproxy flow."""
    raw_ip: str | None = None
    peer = getattr(flow.client_conn, "peername", None)
    if peer and len(peer) >= 1 and peer[0]:
        raw_ip = str(peer[0])
    else:
        addr = getattr(flow.client_conn, "address", None)
        if addr and len(addr) >= 1 and addr[0]:
            raw_ip = str(addr[0])

    if not raw_ip:
        return "0.0.0.0"

    try:
        ip_obj = ipaddress.ip_address(raw_ip.split("%", 1)[0])
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return str(ip_obj.ipv4_mapped)
        return str(ip_obj)
    except ValueError:
        return raw_ip


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of data."""
    return hashlib.sha256(data).hexdigest()


def request_path(flow: http.HTTPFlow) -> str:
    """Return the normalized URL path (without query string) for a flow's request."""
    raw_path = flow.request.path or "/"
    parsed = urlparse(raw_path)
    return parsed.path or "/"


def make_json_response(
    payload: dict[str, Any] | list[Any],
    status: int = 200,
    extra_headers: dict[str, str] | None = None,
) -> http.Response:
    """Create a mitmproxy JSON HTTP Response."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers: dict[str, str] = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Length": str(len(body)),
    }
    if extra_headers:
        headers.update(extra_headers)
    return http.Response.make(status, body, headers)


def make_sse_response(
    chunks: list[str],
    status: int = 200,
    extra_headers: dict[str, str] | None = None,
) -> http.Response:
    """Create a mitmproxy Server-Sent Events (text/event-stream) HTTP Response."""
    body = "".join(chunks).encode("utf-8")
    headers: dict[str, str] = {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "Content-Length": str(len(body)),
    }
    if extra_headers:
        headers.update(extra_headers)
    return http.Response.make(status, body, headers)


def set_json_request_body(flow: http.HTTPFlow, payload: Any) -> None:
    """Overwrite a flow's request body with serialized JSON, updating encoding/length headers."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if "transfer-encoding" in flow.request.headers:
        del flow.request.headers["transfer-encoding"]
    flow.request.content = encoded


def parse_sse_events(body: bytes) -> list[tuple[str | None, str]]:
    """Parse raw text/event-stream bytes into (event_name, data_str) tuples."""
    text = body.decode("utf-8", errors="replace").replace("\r\n", "\n")
    events: list[tuple[str | None, str]] = []
    for block in text.split("\n\n"):
        if not block.strip():
            continue
        event_name: str | None = None
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        if data_lines:
            events.append((event_name, "\n".join(data_lines)))
    return events


def extract_content_text_and_files(content: Any) -> tuple[str, list[str]]:
    """Extract concatenated text and referenced file IDs from structured message content."""
    if content is None:
        return "", []
    if isinstance(content, str):
        return content, []

    texts: list[str] = []
    file_ids: list[str] = []

    def _walk(node: Any) -> None:
        if node is None:
            return
        if isinstance(node, str):
            if node:
                texts.append(node)
            return
        if isinstance(node, list):
            for item in node:
                _walk(item)
            return
        if isinstance(node, dict):
            if isinstance(node.get("text"), str):
                texts.append(node["text"])
            elif isinstance(node.get("content"), (str, list, dict)):
                _walk(node["content"])

            if isinstance(node.get("parts"), list):
                _walk(node["parts"])

            # Direct or nested file_id / file_uuid / asset_pointer / fileData.fileUri
            for key in ("file_id", "file_uuid", "fileId", "id"):
                val = node.get(key)
                if isinstance(val, str) and node.get("type") in (
                    "file",
                    "input_file",
                    "document",
                    "attachment",
                    "image_file",
                    None,
                ):
                    if key != "id" or node.get("type") in ("file", "input_file", "document"):
                        file_ids.append(val)

            if isinstance(node.get("file"), dict) and isinstance(node["file"].get("file_id"), str):
                file_ids.append(node["file"]["file_id"])

            source = node.get("source")
            if isinstance(source, dict) and isinstance(source.get("file_id"), str):
                file_ids.append(source["file_id"])

            file_data = node.get("fileData") or node.get("file_data")
            if isinstance(file_data, dict):
                uri = file_data.get("fileUri") or file_data.get("file_uri")
                if isinstance(uri, str) and uri:
                    file_ids.append(uri)

            pointer = node.get("asset_pointer")
            if isinstance(pointer, str) and pointer:
                for prefix in ("file-service://", "sediment://"):
                    if pointer.startswith(prefix):
                        pointer = pointer[len(prefix) :]
                file_ids.append(pointer)

    _walk(content)
    # Preserve order while deduplicating file IDs
    deduped_files = list(dict.fromkeys(fid for fid in file_ids if fid))
    return "\n".join(t for t in texts if t), deduped_files


class SiteAdapter(ABC):
    """Base contract for per-site request parsing and synthetic reply generation."""

    site: ClassVar[SiteName]
    hosts: ClassVar[frozenset[str]] = frozenset()

    @abstractmethod
    def match(self, flow: http.HTTPFlow) -> bool:
        """Return True if this adapter handles the given request flow."""

    def is_upload(self, flow: http.HTTPFlow) -> bool:
        """Return True if the matched flow is a file upload request."""
        return False

    @abstractmethod
    def parse(self, flow: http.HTTPFlow) -> list[ParsedRequest]:
        """Parse the request flow into one or more ScanRequest + optional raw_bytes items."""

    @abstractmethod
    def reply(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow,
    ) -> http.Response | None:
        """Build a synthetic assistant response in the site's native streaming/JSON format."""

    @abstractmethod
    def upload_error(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow | None = None,
    ) -> http.Response | None:
        """Build a 4xx error response in the site's upload-error format."""

    def extract_upload_file_ids(self, flow: http.HTTPFlow) -> list[str]:
        """Extract site-assigned file ID(s) from a forwarded upload response."""
        if flow.response is None:
            return []
        try:
            body = decode_response_body(flow.response)
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return []
        if not isinstance(data, dict):
            return []
        for key in ("file_id", "file_uuid", "uuid", "id"):
            val = data.get(key)
            if isinstance(val, str) and val:
                return [val]
        if isinstance(data.get("file"), dict):
            for key in ("name", "uri", "id", "file_id"):
                val = data["file"].get(key)
                if isinstance(val, str) and val:
                    return [val]
        return []

    def rewrite_request(
        self,
        flow: http.HTTPFlow,
        fake_ids: set[str],
        state: ConversationState | None = None,
    ) -> bool:
        """Strip issued fake message IDs from later requests; return True if modified."""
        return False

    def validate_reply(self, response: http.Response, flow: http.HTTPFlow | None = None) -> bool:
        """Validate that a synthetic reply or upload error matches expected site schema."""
        return 200 <= response.status_code < 500 and bool(response.raw_content)

    @staticmethod
    def _record_fake_ids(flow: http.HTTPFlow, fake_ids: list[str]) -> None:
        existing = flow.metadata.setdefault("proxy_fake_ids", [])
        if isinstance(existing, list):
            for fid in fake_ids:
                if fid and fid not in existing:
                    existing.append(fid)
