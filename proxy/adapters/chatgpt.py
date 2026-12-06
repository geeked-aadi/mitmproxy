"""ChatGPT web UI adapter (chatgpt.com, chat.openai.com)."""

from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING, Any, ClassVar
from urllib.parse import urlparse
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
from proxy.state import PresignedUpload

if TYPE_CHECKING:
    from proxy.state import ConversationState

_CONVERSATION_PATHS = frozenset(
    {
        "/backend-api/conversation",
        "/backend-api/f/conversation",
        "/backend-api/conversation/experimental",
        "/backend-anon/conversation",
        "/backend-anon/f/conversation",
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

_PRESIGNED_CONTROL_RE = re.compile(
    r"^/backend-api/files(?:/upload_reservations(?:/[^/]+(?:/[^/]+)?)?|/process_upload_stream|/library|/create|/prepare|/complete|/([^/]+)/uploaded)?/?$",
    re.IGNORECASE,
)


def _extract_file_id_from_obj(obj: dict[str, Any]) -> str | None:
    """Extract a ChatGPT file_id from common JSON keys or asset pointers."""
    for key in ("file_id", "id"):
        val = obj.get(key)
        if isinstance(val, str) and val:
            return val
    pointer = obj.get("asset_pointer")
    if isinstance(pointer, str) and pointer:
        for prefix in ("file-service://", "sediment://"):
            if pointer.startswith(prefix):
                pointer = pointer[len(prefix) :]
        return pointer or None
    return None


def _collect_presigned_entries(
    node: Any,
    fallback_file_id: str | None = None,
    fallback_name: str = "upload.bin",
    fallback_mime: str = "application/octet-stream",
) -> list[dict[str, str | None]]:
    """Recursively collect {upload_url, file_id, file_name, mime_type} entries from JSON."""
    found: list[dict[str, str | None]] = []
    if isinstance(node, list):
        for item in node:
            found.extend(
                _collect_presigned_entries(item, fallback_file_id, fallback_name, fallback_mime)
            )
        return found
    if not isinstance(node, dict):
        return found

    local_fid = _extract_file_id_from_obj(node) or fallback_file_id
    local_name = str(
        node.get("file_name") or node.get("filename") or node.get("name") or fallback_name
    )
    local_mime = str(
        node.get("mime_type") or node.get("content_type") or fallback_mime
    )
    url = node.get("upload_url") or node.get("presigned_url")
    if isinstance(url, str) and url.startswith(("http://", "https://")):
        found.append(
            {
                "upload_url": url,
                "file_id": local_fid,
                "file_name": local_name,
                "mime_type": local_mime,
            }
        )
    for key, val in node.items():
        if key in ("upload_url", "presigned_url"):
            continue
        if isinstance(val, (dict, list)):
            found.extend(_collect_presigned_entries(val, local_fid, local_name, local_mime))
    return found


class ChatGPTAdapter(SiteAdapter):
    """Adapter for ChatGPT web UI multipart uploads, presigned uploads, and SSE conversations."""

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

    @classmethod
    def is_presigned_control(cls, flow: http.HTTPFlow) -> bool:
        """Return True for ChatGPT JSON file reservation / upload finalization calls."""
        host = flow.request.pretty_host.lower()
        if host not in cls.hosts or flow.request.method.upper() != "POST":
            return False
        path = request_path(flow)
        if not _PRESIGNED_CONTROL_RE.match(path):
            return False
        ct = flow.request.headers.get("content-type", "").lower()
        return "multipart/" not in ct and "application/octet-stream" not in ct

    @classmethod
    def extract_presign_request_meta(cls, flow: http.HTTPFlow) -> dict[str, Any]:
        """Extract requested file_name, mime_type, and file_id from ChatGPT JSON control body/path."""
        meta: dict[str, Any] = {
            "file_name": "upload.bin",
            "mime_type": "application/octet-stream",
            "file_id": None,
            "path": request_path(flow),
        }
        m = _PRESIGNED_CONTROL_RE.match(request_path(flow))
        if m and m.group(1):
            meta["file_id"] = m.group(1)
        try:
            data = parse_json_body(flow.request)
        except ValueError:
            return meta
        if isinstance(data, dict):
            fid = _extract_file_id_from_obj(data)
            if fid:
                meta["file_id"] = fid
            fname = data.get("file_name") or data.get("filename") or data.get("name")
            if isinstance(fname, str) and fname:
                meta["file_name"] = fname
            mime = data.get("mime_type") or data.get("content_type")
            if isinstance(mime, str) and mime:
                meta["mime_type"] = mime
            file_obj = data.get("file")
            if isinstance(file_obj, dict):
                if not meta["file_id"]:
                    meta["file_id"] = _extract_file_id_from_obj(file_obj)
                f_name = file_obj.get("file_name") or file_obj.get("filename") or file_obj.get("name")
                if isinstance(f_name, str) and f_name:
                    meta["file_name"] = f_name
                f_mime = file_obj.get("mime_type") or file_obj.get("content_type")
                if isinstance(f_mime, str) and f_mime:
                    meta["mime_type"] = f_mime
            files_list = data.get("files") or data.get("reservations")
            if isinstance(files_list, list) and files_list and isinstance(files_list[0], dict):
                first = files_list[0]
                if not meta["file_id"]:
                    meta["file_id"] = _extract_file_id_from_obj(first)
                f_name = first.get("file_name") or first.get("filename") or first.get("name")
                if isinstance(f_name, str) and f_name:
                    meta["file_name"] = f_name
                f_mime = first.get("mime_type") or first.get("content_type")
                if isinstance(f_mime, str) and f_mime:
                    meta["mime_type"] = f_mime
        return meta

    @classmethod
    def extract_presigned_uploads(
        cls,
        flow: http.HTTPFlow,
        meta: dict[str, Any] | None = None,
    ) -> list[PresignedUpload]:
        """Extract PresignedUpload entries from a ChatGPT JSON reservation/files response."""
        if flow.response is None:
            return []
        try:
            body = decode_response_body(flow.response)
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return []
        req_meta = meta or {}
        entries = _collect_presigned_entries(
            data,
            fallback_file_id=req_meta.get("file_id"),
            fallback_name=str(req_meta.get("file_name") or "upload.bin"),
            fallback_mime=str(req_meta.get("mime_type") or "application/octet-stream"),
        )
        client_ip = get_client_ip(flow)
        uploads: list[PresignedUpload] = []
        for entry in entries:
            url = str(entry["upload_url"] or "")
            parsed = urlparse(url)
            if not parsed.hostname:
                continue
            uploads.append(
                PresignedUpload(
                    upload_url=url,
                    host=parsed.hostname.lower(),
                    path=parsed.path or "/",
                    file_id=entry["file_id"],
                    file_name=str(entry["file_name"] or "upload.bin"),
                    mime_type=str(entry["mime_type"] or "application/octet-stream"),
                    site=cls.site,
                    client_ip=client_ip,
                )
            )
        return uploads

    def parse(self, flow: http.HTTPFlow) -> list[ParsedRequest]:
        host = flow.request.pretty_host.lower()
        if self.is_upload(flow):
            return self._parse_upload(flow, host)
        return [self._parse_conversation(flow, host)]

    def parse_presigned_put(
        self,
        flow: http.HTTPFlow,
        presigned: PresignedUpload,
    ) -> list[ParsedRequest]:
        """Parse the binary or multipart body sent to a ChatGPT presigned upload URL."""
        host = flow.request.pretty_host.lower()
        body = decode_request_body(flow.request)
        ct = flow.request.headers.get("content-type", "")
        return self._parse_upload_bytes(
            flow=flow,
            host=host,
            body=body,
            ct=ct,
            fallback_name=presigned.file_name,
            fallback_mime=presigned.mime_type,
        )

    def _parse_upload(self, flow: http.HTTPFlow, host: str) -> list[ParsedRequest]:
        body = decode_request_body(flow.request)
        ct = flow.request.headers.get("content-type", "")
        fallback_name = flow.request.headers.get("x-file-name") or "upload.bin"
        return self._parse_upload_bytes(
            flow=flow,
            host=host,
            body=body,
            ct=ct,
            fallback_name=fallback_name,
            fallback_mime=ct or "application/octet-stream",
        )

    def _parse_upload_bytes(
        self,
        *,
        flow: http.HTTPFlow,
        host: str,
        body: bytes,
        ct: str,
        fallback_name: str,
        fallback_mime: str,
    ) -> list[ParsedRequest]:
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
                                name=part.filename or fallback_name,
                                mime=part.content_type,
                                size=len(part.data),
                                sha256=sha256_hex(part.data),
                            ),
                        ),
                        raw_bytes=part.data,
                    )
                )
            return out

        return [
            ParsedRequest(
                scan_request=ScanRequest(
                    kind="file",
                    client_ip=client_ip,
                    host=host,
                    site=self.site,
                    file=FileMeta(
                        name=fallback_name,
                        mime=ct or fallback_mime,
                        size=len(body),
                        sha256=sha256_hex(body),
                    ),
                ),
                raw_bytes=body,
            )
        ]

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
                        fid = att.get("id") or att.get("file_id") or att.get("fileId") or att.get("file_token")
                        if isinstance(fid, str) and fid:
                            file_ids.append(fid)

            turns.append((role, text, msg_id))

        if isinstance(data.get("attachments"), list):
            for att in data["attachments"]:
                if isinstance(att, dict):
                    fid = att.get("id") or att.get("file_id") or att.get("fileId") or att.get("file_token")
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
