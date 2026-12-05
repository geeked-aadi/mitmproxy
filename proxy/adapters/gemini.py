"""Gemini web UI adapter (gemini.google.com nested StreamGenerate/batchexecute format)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import parse_qsl, urlencode
from uuid import uuid4

from mitmproxy import http

from proxy.adapters.base import (
    SiteAdapter,
    get_client_ip,
    make_json_response,
    request_path,
    sha256_hex,
)
from proxy.body import decode_request_body, decode_response_body, parse_multipart_body
from proxy.models import (
    FileMeta,
    ParsedRequest,
    PromptPayload,
    ScanRequest,
    ScanResponse,
    SiteName,
    VerdictDirective,
)

if TYPE_CHECKING:
    from proxy.state import ConversationState


class GeminiAdapter(SiteAdapter):
    """Adapter for gemini.google.com nested RPC uploads and StreamGenerate conversations."""

    site: ClassVar[SiteName] = "gemini"
    hosts: ClassVar[frozenset[str]] = frozenset(
        {
            "gemini.google.com",
            "content-push.sandbox.google.com",
            "push.clients6.google.com",
        }
    )

    def match(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        if host not in self.hosts:
            return False
        method = flow.request.method.upper()
        path = request_path(flow).lower()
        if host in ("content-push.sandbox.google.com", "push.clients6.google.com"):
            return method in ("POST", "PUT")
        if method in ("POST", "PUT") and (
            "upload" in path or bool(flow.request.headers.get("x-goog-upload-command"))
        ):
            return True
        if method == "POST" and (
            "streamgenerate" in path or "batchexecute" in path or path == "/api/generate"
        ):
            return True
        return False

    def is_upload(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        path = request_path(flow).lower()
        return (
            "upload" in path
            or host in ("content-push.sandbox.google.com", "push.clients6.google.com")
            or bool(flow.request.headers.get("x-goog-upload-command"))
        )

    def parse(self, flow: http.HTTPFlow) -> list[ParsedRequest]:
        host = flow.request.pretty_host.lower()
        if self.is_upload(flow):
            return self._parse_upload(flow, host)
        item = self._parse_conversation(flow, host)
        return [item] if item is not None else []

    def _parse_upload(self, flow: http.HTTPFlow, host: str) -> list[ParsedRequest]:
        cmd = flow.request.headers.get("x-goog-upload-command", "").lower()
        if cmd and "finalize" not in cmd:
            return []

        body = decode_request_body(flow.request)
        ct = flow.request.headers.get("content-type", "")
        client_ip = get_client_ip(flow)

        if "multipart/" in ct.lower():
            parts = parse_multipart_body(ct, body)
            file_parts = [
                p
                for p in parts
                if p.filename is not None or p.field_name in ("file", "upload", "data")
            ]
            if not file_parts:
                raise ValueError("Gemini multipart upload missing file part")
            return [
                ParsedRequest(
                    scan_request=ScanRequest(
                        kind="file",
                        client_ip=client_ip,
                        host=host,
                        site=self.site,
                        file=FileMeta(
                            name=part.filename or "upload.bin",
                            mime=part.content_type,
                            size=len(part.data),
                            sha256=sha256_hex(part.data),
                        ),
                    ),
                    raw_bytes=part.data,
                )
                for part in file_parts
            ]

        if body:
            name = (
                flow.request.headers.get("x-goog-upload-file-name")
                or flow.request.headers.get("x-file-name")
                or "upload.bin"
            )
            return [
                ParsedRequest(
                    scan_request=ScanRequest(
                        kind="file",
                        client_ip=client_ip,
                        host=host,
                        site=self.site,
                        file=FileMeta(
                            name=name,
                            mime=ct or "application/octet-stream",
                            size=len(body),
                            sha256=sha256_hex(body),
                        ),
                    ),
                    raw_bytes=body,
                )
            ]
        if cmd:
            return []
        raise ValueError("Empty Gemini upload body")

    @staticmethod
    def _decode_freq_inner(flow: http.HTTPFlow) -> tuple[list[tuple[str, str]] | None, Any, Any]:
        """Return (form_pairs_or_None, outer_f_req, inner_payload)."""
        raw_bytes = decode_request_body(flow.request)
        ct = flow.request.headers.get("content-type", "").lower()
        text = raw_bytes.decode("utf-8", errors="replace")

        if "application/x-www-form-urlencoded" in ct or "f.req=" in text:
            pairs = parse_qsl(text, keep_blank_values=True)
            freq_val = next((v for k, v in pairs if k == "f.req"), None)
            if freq_val is None:
                raise ValueError("Gemini form body missing f.req parameter")
            outer = json.loads(freq_val)
            inner = GeminiAdapter._unwrap_outer_freq(outer)
            return pairs, outer, inner

        outer = json.loads(text)
        inner = GeminiAdapter._unwrap_outer_freq(outer)
        return None, outer, inner

    @staticmethod
    def _unwrap_outer_freq(outer: Any) -> Any:
        if isinstance(outer, list):
            # StreamGenerate: [null, "<inner_json>"]
            if len(outer) >= 2 and isinstance(outer[1], str):
                return json.loads(outer[1])
            # batchexecute: [[["rpc_id", "<inner_json>", null, "generic"]]]
            if (
                len(outer) >= 1
                and isinstance(outer[0], list)
                and outer[0]
                and isinstance(outer[0][0], list)
                and len(outer[0][0]) >= 2
                and isinstance(outer[0][0][1], str)
            ):
                return json.loads(outer[0][0][1])
        return outer

    @staticmethod
    def _extract_nested_file_ids(node: Any) -> list[str]:
        found: list[str] = []
        if isinstance(node, list):
            for item in node:
                if (
                    isinstance(item, list)
                    and item
                    and isinstance(item[0], list)
                    and item[0]
                    and isinstance(item[0][0], str)
                    and item[0][0]
                ):
                    found.append(item[0][0])
                elif isinstance(item, str) and (
                    item.startswith("/contrib_service/")
                    or item.startswith("file-")
                    or item.startswith("https://lh3.googleusercontent.com/")
                ):
                    found.append(item)
                elif isinstance(item, list):
                    found.extend(GeminiAdapter._extract_nested_file_ids(item))
        return list(dict.fromkeys(found))

    @staticmethod
    def _collect_contrib_refs(node: Any) -> list[str]:
        found: list[str] = []
        if isinstance(node, str):
            if (
                node.startswith("/contrib_service/")
                or node.startswith("file-")
                or node.startswith("https://lh3.googleusercontent.com/")
            ):
                found.append(node)
        elif isinstance(node, list):
            for item in node:
                found.extend(GeminiAdapter._collect_contrib_refs(item))
        elif isinstance(node, dict):
            for val in node.values():
                found.extend(GeminiAdapter._collect_contrib_refs(val))
        return list(dict.fromkeys(found))

    def _parse_conversation(self, flow: http.HTTPFlow, host: str) -> ParsedRequest | None:
        _, _, inner = self._decode_freq_inner(flow)
        if not isinstance(inner, list) or not inner:
            return None

        path = request_path(flow).lower()
        prompt_text = ""
        file_ids: list[str] = []
        if isinstance(inner[0], list) and inner[0]:
            if isinstance(inner[0][0], str):
                prompt_text = inner[0][0]
            elif isinstance(inner[0][0], list):
                prompt_text = "\n".join(x for x in inner[0][0] if isinstance(x, str))
            if len(inner[0]) > 3:
                file_ids.extend(self._extract_nested_file_ids(inner[0][3]))
            if len(inner[0]) > 1:
                file_ids.extend(self._collect_contrib_refs(inner[0][1:]))

        for idx in range(1, len(inner)):
            if idx != 2:
                file_ids.extend(self._collect_contrib_refs(inner[idx]))
        file_ids = list(dict.fromkeys(file_ids))

        if not prompt_text and path == "/api/generate" and isinstance(inner[0], str):
            prompt_text = inner[0]

        if not prompt_text.strip() and not file_ids:
            return None

        conv_id: str | None = None
        parent_id: str | None = None
        if len(inner) > 2 and isinstance(inner[2], list):
            if len(inner[2]) >= 1 and isinstance(inner[2][0], str) and inner[2][0]:
                conv_id = inner[2][0]
            if len(inner[2]) >= 2 and isinstance(inner[2][1], str) and inner[2][1]:
                parent_id = inner[2][1]

        return ParsedRequest(
            scan_request=ScanRequest(
                kind="prompt",
                client_ip=get_client_ip(flow),
                host=host,
                site=self.site,
                prompt=PromptPayload(text=prompt_text, history=[], file_ids=file_ids),
            ),
            parent_message_id=parent_id,
            conversation_id=conv_id,
            stream=True,
        )

    def extract_upload_file_ids(self, flow: http.HTTPFlow) -> list[str]:
        if flow.response is None:
            return []
        ids = super().extract_upload_file_ids(flow)
        if ids:
            return ids
        body = decode_response_body(flow.response).decode("utf-8", errors="ignore").strip()
        if not body or body.startswith("<"):
            return []
        cleaned = body[4:].lstrip() if body.startswith(")]}'") else body
        try:
            parsed = json.loads(cleaned)
            refs = self._collect_contrib_refs(parsed)
            if refs:
                return refs
        except ValueError:
            pass
        first_line = body.splitlines()[0].strip()
        return [first_line] if first_line else []

    def rewrite_request(
        self,
        flow: http.HTTPFlow,
        fake_ids: set[str],
        state: ConversationState | None = None,
    ) -> bool:
        if not fake_ids or self.is_upload(flow):
            return False
        try:
            pairs, outer, inner = self._decode_freq_inner(flow)
        except (ValueError, json.JSONDecodeError):
            return False

        if not isinstance(inner, list) or len(inner) <= 2 or not isinstance(inner[2], list):
            return False

        ctx = inner[2]
        modified = False
        client_ip = get_client_ip(flow)
        for idx in (1, 2):
            if idx < len(ctx) and isinstance(ctx[idx], str) and ctx[idx] in fake_ids:
                resolved = (
                    state.resolve_real_parent(client_ip, self.site, ctx[idx])
                    if state is not None
                    else ""
                )
                ctx[idx] = resolved or ""
                modified = True

        if not modified:
            return False

        new_inner_str = json.dumps(inner, ensure_ascii=False, separators=(",", ":"))
        if isinstance(outer, list) and len(outer) >= 2 and isinstance(outer[1], str):
            outer[1] = new_inner_str
        elif (
            isinstance(outer, list)
            and outer
            and isinstance(outer[0], list)
            and outer[0]
            and isinstance(outer[0][0], list)
            and len(outer[0][0]) >= 2
        ):
            outer[0][0][1] = new_inner_str
        else:
            outer = inner

        if pairs is not None:
            new_freq = json.dumps(outer, ensure_ascii=False, separators=(",", ":"))
            updated_pairs = [(k, new_freq if k == "f.req" else v) for k, v in pairs]
            encoded = urlencode(updated_pairs).encode("utf-8")
        else:
            encoded = json.dumps(outer, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

        if "transfer-encoding" in flow.request.headers:
            del flow.request.headers["transfer-encoding"]
        flow.request.content = encoded
        return True

    def reply(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow,
    ) -> http.Response | None:
        directive = VerdictDirective.from_any(verdict)
        text = directive.render_text()

        conv_id = directive.conversation_id or f"c_{uuid4().hex[:16]}"
        try:
            _, _, inner = self._decode_freq_inner(flow)
            if isinstance(inner, list) and len(inner) > 2 and isinstance(inner[2], list) and inner[2]:
                if isinstance(inner[2][0], str) and inner[2][0]:
                    conv_id = inner[2][0]
        except (ValueError, json.JSONDecodeError):
            pass

        fake_resp_id = f"r_{uuid4().hex[:16]}"
        fake_choice_id = f"rc_{uuid4().hex[:16]}"
        self._record_fake_ids(flow, [fake_resp_id, fake_choice_id])

        inner_payload = [
            None,
            [conv_id, fake_resp_id],
            None,
            None,
            [[fake_choice_id, [text], [], None, None, None, None, None, [1]]],
        ]
        envelope = [["wrb.fr", None, json.dumps(inner_payload, ensure_ascii=False), None, None, None, "generic"]]
        envelope_str = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
        body = f")]}}'\n\n{len(envelope_str.encode('utf-8'))}\n{envelope_str}\n".encode("utf-8")

        return http.Response.make(
            200,
            body,
            {
                "Content-Type": "application/json; charset=utf-8",
                "Cache-Control": "no-store",
                "Content-Length": str(len(body)),
            },
        )

    def upload_error(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow | None = None,
    ) -> http.Response | None:
        directive = VerdictDirective.from_any(verdict)
        text = directive.render_text()
        return make_json_response(
            {
                "error": {
                    "code": 400,
                    "message": text,
                    "status": "INVALID_ARGUMENT",
                }
            },
            status=400,
        )

    def validate_reply(self, response: http.Response, flow: http.HTTPFlow | None = None) -> bool:
        body = response.raw_content or b""
        if response.status_code >= 400:
            try:
                data = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return False
            return (
                isinstance(data, dict)
                and isinstance(data.get("error"), dict)
                and isinstance(data["error"].get("message"), str)
            )

        text = body.decode("utf-8", errors="replace")
        if not text.startswith(")]}'"):
            return False
        lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().isdigit() and ln.strip() != ")]}'"]
        if not lines:
            return False
        try:
            outer = json.loads(lines[0])
            if not (isinstance(outer, list) and outer and isinstance(outer[0], list)):
                return False
            if outer[0][0] != "wrb.fr" or not isinstance(outer[0][2], str):
                return False
            inner = json.loads(outer[0][2])
            return (
                isinstance(inner, list)
                and len(inner) >= 5
                and isinstance(inner[4], list)
                and isinstance(inner[4][0], list)
                and isinstance(inner[4][0][1], list)
            )
        except (ValueError, IndexError, TypeError):
            return False
