"""ChatGPT web UI adapter (chatgpt.com, chat.openai.com)."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any, ClassVar
from uuid import uuid4

from mitmproxy import http

from proxy.adapters.base import (
    SiteAdapter,
    extract_content_text_and_files,
    get_client_ip,
    make_json_response,
    make_sse_response,
    parse_sse_events,
    request_path,
    set_json_request_body,
    sha256_hex,
)
from proxy.body import decode_request_body, decode_response_body, parse_json_body, parse_multipart_body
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

_CONVERSATION_PATHS = frozenset(
    {
        "/backend-api/conversation",
        "/backend-api/f/conversation",
        "/backend-api/conversation/experimental",
        "/api/conversation",
    }
)

_UPLOAD_PATHS = frozenset(
    {
        "/backend-api/files",
        "/backend-api/files/upload",
        "/backend-api/aic/upload",
        "/api/files",
    }
)


class ChatGPTAdapter(SiteAdapter):
    """Adapter for ChatGPT web UI multipart uploads and SSE conversations."""

    site: ClassVar[SiteName] = "chatgpt"
    hosts: ClassVar[frozenset[str]] = frozenset({"chatgpt.com", "chat.openai.com"})

    def match(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        if host not in self.hosts or flow.request.method.upper() != "POST":
            return False
        path = request_path(flow)
        if path in _CONVERSATION_PATHS:
            return True
        if path in _UPLOAD_PATHS:
            ct = flow.request.headers.get("content-type", "").lower()
            return "multipart/" in ct or "application/octet-stream" in ct
        return False

    def is_upload(self, flow: http.HTTPFlow) -> bool:
        return request_path(flow) in _UPLOAD_PATHS

    def parse(self, flow: http.HTTPFlow) -> list[ParsedRequest]:
        host = flow.request.pretty_host.lower()
        if self.is_upload(flow):
            return self._parse_upload(flow, host)
        return [self._parse_conversation(flow, host)]

    def _parse_upload(self, flow: http.HTTPFlow, host: str) -> list[ParsedRequest]:
        body = decode_request_body(flow.request)
        ct = flow.request.headers.get("content-type", "")
        client_ip = get_client_ip(flow)

        if "multipart/" in ct.lower():
            parts = parse_multipart_body(ct, body)
            file_parts = [
                p
                for p in parts
                if p.filename is not None or p.field_name in ("file", "upload", "data", "document")
            ]
            if not file_parts:
                raise ValueError("ChatGPT multipart upload missing file part")
            out: list[ParsedRequest] = []
            for part in file_parts:
                out.append(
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
                )
            return out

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
        raise ValueError("Empty ChatGPT upload body")

    def _parse_conversation(self, flow: http.HTTPFlow, host: str) -> ParsedRequest:
        data = parse_json_body(flow.request)
        if not isinstance(data, dict):
            raise ValueError("ChatGPT conversation payload must be a JSON object")

        messages = data.get("messages")
        if not isinstance(messages, list) or not messages:
            raise ValueError("ChatGPT conversation payload missing messages list")

        turns: list[tuple[str, str, str | None]] = []
        file_ids: list[str] = []

        for msg in messages:
            if not isinstance(msg, dict):
                continue
            author = msg.get("author")
            role = (
                str(author.get("role") or "user")
                if isinstance(author, dict)
                else str(msg.get("role") or "user")
            )
            msg_id = str(msg["id"]) if isinstance(msg.get("id"), str) else None

            text, content_files = extract_content_text_and_files(msg.get("content"))
            file_ids.extend(content_files)

            meta = msg.get("metadata")
            if isinstance(meta, dict) and isinstance(meta.get("attachments"), list):
                for att in meta["attachments"]:
                    if isinstance(att, dict):
                        fid = att.get("id") or att.get("file_id")
                        if isinstance(fid, str) and fid:
                            file_ids.append(fid)

            turns.append((role, text, msg_id))

        if isinstance(data.get("attachments"), list):
            for att in data["attachments"]:
                if isinstance(att, dict):
                    fid = att.get("id") or att.get("file_id")
                    if isinstance(fid, str) and fid:
                        file_ids.append(fid)

        if not turns:
            raise ValueError("ChatGPT conversation has no valid messages")

        last_user_idx = -1
        for idx in range(len(turns) - 1, -1, -1):
            if turns[idx][0] == "user":
                last_user_idx = idx
                break
        target_idx = last_user_idx if last_user_idx != -1 else len(turns) - 1

        latest_text = turns[target_idx][1]
        user_msg_id = turns[target_idx][2]
        history = [
            HistoryItem(role=role, text=txt)
            for idx, (role, txt, _) in enumerate(turns)
            if idx != target_idx
        ]

        parent_id = data.get("parent_message_id")
        conv_id = data.get("conversation_id")
        model = data.get("model")

        return ParsedRequest(
            scan_request=ScanRequest(
                kind="prompt",
                client_ip=get_client_ip(flow),
                host=host,
                site=self.site,
                prompt=PromptPayload(
                    text=latest_text,
                    history=history,
                    file_ids=list(dict.fromkeys(file_ids)),
                ),
            ),
            user_message_id=user_msg_id,
            parent_message_id=str(parent_id) if isinstance(parent_id, str) else None,
            conversation_id=str(conv_id) if isinstance(conv_id, str) else None,
            model=str(model) if isinstance(model, str) else "auto",
            stream=True,
        )

    def extract_upload_file_ids(self, flow: http.HTTPFlow) -> list[str]:
        if flow.response is None:
            return []
        try:
            body = decode_response_body(flow.response)
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return []
        if not isinstance(data, dict):
            return []
        for key in ("file_id", "id"):
            val = data.get(key)
            if isinstance(val, str) and val:
                return [val]
        pointer = data.get("asset_pointer")
        if isinstance(pointer, str) and pointer:
            for prefix in ("file-service://", "sediment://"):
                if pointer.startswith(prefix):
                    pointer = pointer[len(prefix) :]
            return [pointer]
        return super().extract_upload_file_ids(flow)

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
        messages = data.get("messages")
        if isinstance(messages, list):
            filtered = [
                m for m in messages if not (isinstance(m, dict) and m.get("id") in fake_ids)
            ]
            if len(filtered) != len(messages):
                data["messages"] = filtered
                modified = True

        parent_id = data.get("parent_message_id")
        if isinstance(parent_id, str) and parent_id in fake_ids:
            client_ip = get_client_ip(flow)
            if state is not None:
                resolved = state.resolve_real_parent(client_ip, self.site, parent_id)
                if resolved is not None:
                    data["parent_message_id"] = resolved
                else:
                    data.pop("parent_message_id", None)
            else:
                data.pop("parent_message_id", None)
            modified = True

        if modified:
            set_json_request_body(flow, data)
        return modified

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

        conv_id = directive.conversation_id or req_data.get("conversation_id") or str(uuid4())
        model_slug = directive.model or req_data.get("model") or "auto"
        fake_msg_id = str(uuid4())
        self._record_fake_ids(flow, [fake_msg_id])
        now = time.time()

        def _make_message_frame(status: str, end_turn: bool, is_complete: bool) -> dict[str, Any]:
            metadata: dict[str, Any] = {
                "message_type": "next",
                "model_slug": model_slug,
                "is_complete": is_complete,
            }
            if end_turn:
                metadata["finish_details"] = {"type": "stop", "stop_tokens": [200002]}
            return {
                "message": {
                    "id": fake_msg_id,
                    "author": {"role": "assistant", "name": None, "metadata": {}},
                    "create_time": now,
                    "update_time": None,
                    "content": {"content_type": "text", "parts": [text]},
                    "status": status,
                    "end_turn": end_turn,
                    "weight": 1.0,
                    "metadata": metadata,
                    "recipient": "all",
                    "channel": None,
                },
                "conversation_id": conv_id,
                "error": None,
            }

        frame_in_progress = _make_message_frame("in_progress", end_turn=False, is_complete=False)
        frame_done = _make_message_frame("finished_successfully", end_turn=True, is_complete=True)
        return make_sse_response(
            [
                f"data: {json.dumps(frame_in_progress, ensure_ascii=False)}\n\n",
                f"data: {json.dumps(frame_done, ensure_ascii=False)}\n\n",
                "data: [DONE]\n\n",
            ]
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
                "detail": text,
                "error": {
                    "message": text,
                    "type": "invalid_request_error",
                    "code": "file_blocked",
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
            return isinstance(data, dict) and (
                isinstance(data.get("detail"), str)
                or (isinstance(data.get("error"), dict) and isinstance(data["error"].get("message"), str))
            )

        if "text/event-stream" not in ct:
            return False
        events = parse_sse_events(body)
        if not events or events[-1][1] != "[DONE]":
            return False

        saw_finished = False
        for _, data_str in events:
            if data_str == "[DONE]":
                continue
            try:
                obj = json.loads(data_str)
            except ValueError:
                return False
            if not isinstance(obj, dict) or not isinstance(obj.get("message"), dict):
                return False
            msg = obj["message"]
            author = msg.get("author")
            content = msg.get("content")
            if not isinstance(author, dict) or author.get("role") != "assistant":
                return False
            if not isinstance(content, dict) or not isinstance(content.get("parts"), list):
                return False
            if msg.get("status") == "finished_successfully" and msg.get("end_turn") is True:
                saw_finished = True
        return saw_finished
