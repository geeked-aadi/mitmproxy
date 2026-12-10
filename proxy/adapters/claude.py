"""Claude web UI adapter (claude.ai)."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, ClassVar
from uuid import uuid4

from mitmproxy import http

from proxy.adapters.base import (
    SiteAdapter,
    get_client_ip,
    make_json_response,
    make_sse_response,
    parse_sse_events,
    request_path,
    set_json_request_body,
    sha256_hex,
)
from proxy.body import decode_request_body, parse_json_body, parse_multipart_body
from proxy.models import (
    FileMeta,
    HistoryItem,
    ParsedRequest,
    PromptPayload,
    ScanRequest,
    ScanResponse,
    SiteName,
    VerdictDirective,
)

if TYPE_CHECKING:
    from proxy.state import ConversationState

_CLAUDE_UPLOAD_RE = re.compile(
    r"^/api/(?:organizations/[^/]+/(?:(?:chat_)?conversations/[^/]+/)?|[^/]+/)?(?:upload|convert_document|wiggle/upload[-_]file)/?$",
    re.IGNORECASE,
)
_CLAUDE_CONV_RE = re.compile(
    r"^/api/(?:organizations/[^/]+/chat_conversations/[^/]+/(?:completion|retry_completion)|append_message)/?$",
    re.IGNORECASE,
)


class ClaudeAdapter(SiteAdapter):
    """Adapter for claude.ai web UI uploads and SSE completions."""

    site: ClassVar[SiteName] = "claude"
    hosts: ClassVar[frozenset[str]] = frozenset({"claude.ai"})

    def match(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        if host not in self.hosts or flow.request.method.upper() != "POST":
            return False
        path = request_path(flow)
        return bool(_CLAUDE_UPLOAD_RE.match(path) or _CLAUDE_CONV_RE.match(path))

    def is_upload(self, flow: http.HTTPFlow) -> bool:
        return bool(_CLAUDE_UPLOAD_RE.match(request_path(flow)))

    def parse(self, flow: http.HTTPFlow) -> list[ParsedRequest]:
        host = flow.request.pretty_host.lower()
        if self.is_upload(flow):
            return self._parse_upload(flow, host)
        return [self._parse_completion(flow, host)]

    def _parse_upload(self, flow: http.HTTPFlow, host: str) -> list[ParsedRequest]:
        body = decode_request_body(flow.request)
        ct = flow.request.headers.get("content-type", "")
        client_ip = get_client_ip(flow)

        if "multipart/" in ct.lower():
            parts = parse_multipart_body(ct, body)
            file_parts = [
                p
                for p in parts
                if p.filename is not None or p.field_name in ("file", "upload", "document", "data")
            ]
            if not file_parts:
                raise ValueError("Claude multipart upload missing file part")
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
            name = flow.request.headers.get("x-file-name") or "upload.bin"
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
        raise ValueError("Empty Claude upload body")

    def _parse_completion(self, flow: http.HTTPFlow, host: str) -> ParsedRequest:
        data = parse_json_body(flow.request)
        if not isinstance(data, dict):
            raise ValueError("Claude completion payload must be a JSON object")

        prompt_text = data.get("prompt")
        if not isinstance(prompt_text, str):
            raise ValueError("Claude completion payload missing string 'prompt'")

        history: list[HistoryItem] = []
        file_ids: list[str] = []

        for key in ("chat_messages", "messages"):
            msgs = data.get(key)
            if isinstance(msgs, list):
                for m in msgs:
                    if isinstance(m, dict):
                        role = str(m.get("sender") or m.get("role") or "user")
                        txt = m.get("text") or m.get("content") or ""
                        if isinstance(txt, str) and txt:
                            history.append(HistoryItem(role=role, text=txt))

        for fkey in ("files", "wiggle_files", "files_v2"):
            files_field = data.get(fkey)
            if isinstance(files_field, list):
                for f in files_field:
                    if isinstance(f, str) and f:
                        file_ids.append(f)
                    elif isinstance(f, dict):
                        fid = f.get("file_uuid") or f.get("uuid") or f.get("id") or f.get("path") or f.get("file_name")
                        if isinstance(fid, str) and fid:
                            file_ids.append(fid)

        attachments = data.get("attachments")
        if isinstance(attachments, list):
            for att in attachments:
                if isinstance(att, dict):
                    fid = (
                        att.get("file_uuid")
                        or att.get("uuid")
                        or att.get("id")
                        or att.get("path")
                        or att.get("file_name")
                    )
                    if isinstance(fid, str) and fid:
                        file_ids.append(fid)
                    extracted = att.get("extracted_content")
                    if isinstance(extracted, str) and extracted:
                        fname = att.get("file_name") or "attachment"
                        history.append(HistoryItem(role="attachment", text=f"[{fname}]\n{extracted}"))

        parent_uuid = data.get("parent_message_uuid") or data.get("parent_message_id")
        model = data.get("model")

        return ParsedRequest(
            scan_request=ScanRequest(
                kind="prompt",
                client_ip=get_client_ip(flow),
                host=host,
                site=self.site,
                prompt=PromptPayload(
                    text=prompt_text,
                    history=history,
                    file_ids=list(dict.fromkeys(file_ids)),
                ),
            ),
            user_message_id=str(data["message_uuid"]) if isinstance(data.get("message_uuid"), str) else None,
            parent_message_id=str(parent_uuid) if isinstance(parent_uuid, str) else None,
            model=str(model) if isinstance(model, str) else "claude-sonnet",
            stream=True,
        )

    def rewrite_request(
        self,
        flow: http.HTTPFlow,
        fake_ids: set[str],
        state: ConversationState | None = None,
    ) -> bool:
        if not fake_ids or self.is_upload(flow):
            return False
        try:
            data = parse_json_body(flow.request)
        except ValueError:
            return False
        if not isinstance(data, dict):
            return False

        modified = False
        for key in ("parent_message_uuid", "parent_message_id"):
            parent_val = data.get(key)
            if isinstance(parent_val, str) and parent_val in fake_ids:
                client_ip = get_client_ip(flow)
                if state is not None:
                    resolved = state.resolve_real_parent(client_ip, self.site, parent_val)
                    if resolved is not None:
                        data[key] = resolved
                    else:
                        data.pop(key, None)
                else:
                    data.pop(key, None)
                modified = True

        for list_key in ("chat_messages", "messages"):
            msgs = data.get(list_key)
            if isinstance(msgs, list):
                filtered = [
                    m
                    for m in msgs
                    if not (
                        isinstance(m, dict)
                        and (m.get("uuid") in fake_ids or m.get("id") in fake_ids)
                    )
                ]
                if len(filtered) != len(msgs):
                    data[list_key] = filtered
                    modified = True

        if modified:
            set_json_request_body(flow, data)
        return modified

    def extract_upload_file_ids(self, flow: http.HTTPFlow) -> list[str]:
        if flow.response is None:
            return []
        from proxy.adapters.base import decode_response_body

        try:
            body = decode_response_body(flow.response)
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return []
        if not isinstance(data, dict):
            return []
        found: list[str] = []
        for key in ("file_id", "file_uuid", "uuid", "id", "path"):
            val = data.get(key)
            if isinstance(val, str) and val and val not in found:
                found.append(val)
        return found

    def reply(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow,
    ) -> http.Response | None:
        directive = VerdictDirective.from_any(verdict)
        text = directive.render_text()

        req_data: dict[str, Any] = {}
        try:
            parsed = parse_json_body(flow.request)
            if isinstance(parsed, dict):
                req_data = parsed
        except ValueError:
            pass

        model = directive.model or str(req_data.get("model") or "claude-sonnet")
        fake_uuid = str(uuid4())
        msg_id = f"msg_pgw_{fake_uuid[:12]}"
        self._record_fake_ids(flow, [fake_uuid, msg_id])

        chunks = [
            f"event: message_start\ndata: {json.dumps({'type': 'message_start', 'message': {'id': msg_id, 'uuid': fake_uuid, 'type': 'message', 'role': 'assistant', 'content': [], 'model': model, 'stop_reason': None, 'stop_sequence': None, 'usage': {'input_tokens': 0, 'output_tokens': 0}}}, ensure_ascii=False)}\n\n",
            f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'text', 'text': ''}})}\n\n",
            f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': text}}, ensure_ascii=False)}\n\n",
            f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': 0})}\n\n",
            f"event: message_delta\ndata: {json.dumps({'type': 'message_delta', 'delta': {'stop_reason': 'end_turn', 'stop_sequence': None}, 'usage': {'output_tokens': 1}})}\n\n",
            f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n",
        ]
        return make_sse_response(chunks)

    def upload_error(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow | None = None,
    ) -> http.Response | None:
        directive = VerdictDirective.from_any(verdict)
        text = directive.render_text()
        return make_json_response(
            {
                "type": "error",
                "error": {
                    "type": "invalid_request_error",
                    "message": text,
                },
            },
            status=400,
        )

    def validate_reply(self, response: http.Response, flow: http.HTTPFlow | None = None) -> bool:
        body = response.raw_content or b""
        ct = response.headers.get("content-type", "").lower()
        if response.status_code >= 400:
            try:
                data = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return False
            return (
                isinstance(data, dict)
                and data.get("type") == "error"
                and isinstance(data.get("error"), dict)
                and isinstance(data["error"].get("message"), str)
            )

        if "text/event-stream" not in ct:
            return False
        events = parse_sse_events(body)
        event_names = [name for name, _ in events]
        return (
            "message_start" in event_names
            and "content_block_delta" in event_names
            and "message_stop" in event_names
        )
