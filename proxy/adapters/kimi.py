"""Kimi web UI adapter (kimi.moonshot.cn, www.kimi.com, kimi.com, www.kimi.ai, kimi.ai)."""

from __future__ import annotations

import json
import re
import struct
from datetime import datetime, timezone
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

_KIMI_CONV_RE = re.compile(
    r"^/(?:api/chat(?:/[^/]+)?/completion(?:/stream)?|apiv2/kimi\.gateway\.chat\.v1\.ChatService/(?:Chat|Retry|Regenerate|SendMessage))/?$",
    re.IGNORECASE,
)
_KIMI_UPLOAD_RE = re.compile(
    r"^/(?:api/file/upload|apiv2-files/file/upload|apiv2/kimi\.gateway\.chat\.v1\.FileService/Upload)/?$",
    re.IGNORECASE,
)
_KIMI_PRESIGN_CONTROL_RE = re.compile(
    r"^/(?:api/pre-sign-url|api/file(?:/parse_process)?|apiv2/kimi\.gateway\.chat\.v1\.FileService/(?:GetPresignedUrl|CreateFile|ParseFile))/?$",
    re.IGNORECASE,
)
_KIMI_BENIGN_PREFIXES = (
    "/apiv2/kimi.gateway.chat.v1.chatservice/listmessages",
    "/apiv2/kimi.gateway.chat.v1.chatservice/listchats",
    "/apiv2/kimi.gateway.chat.v1.chatservice/getchat",
    "/apiv2/kimi.gateway.chat.v1.chatstatusservice/",
    "/apiv2/kimi.gateway.chat.v1.kimiplusservice/",
    "/apiv2/kimi.gateway.suggest.v1.",
    "/apiv2/kimi.gateway.skill.v1.",
    "/apiv2/kimi.gateway.project.v1.",
    "/apiv2/kimi.gateway.pin.v1.",
    "/apiv2/kimi.gateway.experiment.v1.",
    "/apiv2/kimi.gateway.feed.v1.",
    "/apiv2/kimi.gateway.feedback.v1.",
    "/apiv2/kimi.gateway.membership.",
    "/apiv2/kimi.gateway.notification.v1.",
    "/apiv2/kimi.gateway.order.v1.",
    "/apiv2/kimi.gateway.plugin.v1.",
    "/apiv2/kimi.gateway.trigger.v1.",
    "/apiv2/kimi.outbox.v1.",
    "/api/v2/collect",
    "/ccm/collect",
    "/g/collect",
    "/rmkt/collect",
)


def _decode_connect_frames(raw: bytes) -> list[dict[str, Any]]:
    """Decode Connect-RPC 5-byte envelope frames ([flags:1][len:4][json]) or plain JSON."""
    if not raw:
        return []
    frames: list[dict[str, Any]] = []
    # Connect envelope starts with flag byte 0x00..0x03 followed by 4-byte big-endian length
    pos = 0
    if len(raw) >= 5 and raw[0] in (0, 1, 2, 3):
        while pos + 5 <= len(raw):
            flags = raw[pos]
            if flags not in (0, 1, 2, 3):
                break
            length = struct.unpack(">I", raw[pos + 1 : pos + 5])[0]
            pos += 5
            if pos + length > len(raw):
                break
            chunk = raw[pos : pos + length]
            pos += length
            try:
                obj = json.loads(chunk.decode("utf-8"))
                if isinstance(obj, dict):
                    frames.append(obj)
            except (ValueError, UnicodeDecodeError):
                pass
        if frames and pos == len(raw):
            return frames

    try:
        obj = json.loads(raw.decode("utf-8"))
        return [obj] if isinstance(obj, dict) else []
    except (ValueError, UnicodeDecodeError):
        return []


def _encode_connect_frame(payload: dict[str, Any], flags: int = 0) -> bytes:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return struct.pack(">BI", flags, len(raw)) + raw


def _collect_kimi_urls_and_files(
    node: Any,
    fallback_name: str = "upload.bin",
    fallback_mime: str = "application/octet-stream",
) -> list[dict[str, str | None]]:
    found: list[dict[str, str | None]] = []
    if isinstance(node, list):
        for item in node:
            found.extend(_collect_kimi_urls_and_files(item, fallback_name, fallback_mime))
        return found
    if not isinstance(node, dict):
        return found

    fid = node.get("file_id") or node.get("id") or node.get("object_name")
    fname = str(node.get("file_name") or node.get("filename") or node.get("name") or fallback_name)
    mime = str(node.get("mime_type") or node.get("content_type") or fallback_mime)
    url = node.get("url") or node.get("upload_url") or node.get("presigned_url")
    if isinstance(url, str) and url.startswith(("http://", "https://")):
        found.append(
            {
                "upload_url": url,
                "file_id": str(fid) if isinstance(fid, str) and fid else None,
                "file_name": fname,
                "mime_type": mime,
            }
        )
    for k, v in node.items():
        if k not in ("url", "upload_url", "presigned_url") and isinstance(v, (dict, list)):
            found.extend(_collect_kimi_urls_and_files(v, fallback_name, fallback_mime))
    return found


class KimiAdapter(SiteAdapter):
    """Adapter for kimi.moonshot.cn / kimi.com uploads, presigned URLs, and chat streams."""

    site: ClassVar[SiteName] = "api"
    hosts: ClassVar[frozenset[str]] = frozenset(
        {"kimi.moonshot.cn", "www.kimi.com", "kimi.com", "www.kimi.ai", "kimi.ai"}
    )

    def match(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        if host not in self.hosts or flow.request.method.upper() != "POST":
            return False
        path = request_path(flow)
        if _KIMI_UPLOAD_RE.match(path) or _KIMI_CONV_RE.match(path):
            return True
        if path.startswith("/api/file") and "multipart/" in flow.request.headers.get("content-type", "").lower():
            return True
        return False

    def is_upload(self, flow: http.HTTPFlow) -> bool:
        path = request_path(flow)
        if _KIMI_UPLOAD_RE.match(path):
            return True
        return path.startswith("/api/file") and "multipart/" in flow.request.headers.get("content-type", "").lower()

    @classmethod
    def is_presigned_control(cls, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        if host not in cls.hosts or flow.request.method.upper() != "POST":
            return False
        path = request_path(flow)
        if not _KIMI_PRESIGN_CONTROL_RE.match(path):
            return False
        ct = flow.request.headers.get("content-type", "").lower()
        return "multipart/" not in ct and "application/octet-stream" not in ct

    @classmethod
    def is_benign_control(cls, flow: http.HTTPFlow) -> bool:
        """Return True for Kimi UI metadata/listing/telemetry calls that are not prompts or uploads."""
        host = flow.request.pretty_host.lower()
        if host not in cls.hosts:
            return False
        path = request_path(flow).lower()
        return any(path.startswith(p) for p in _KIMI_BENIGN_PREFIXES)

    @classmethod
    def extract_presign_request_meta(cls, flow: http.HTTPFlow) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "file_name": "upload.bin",
            "mime_type": "application/octet-stream",
            "file_id": None,
            "path": request_path(flow),
        }
        try:
            data = parse_json_body(flow.request)
        except ValueError:
            return meta
        if isinstance(data, dict):
            fid = data.get("file_id") or data.get("id")
            if isinstance(fid, str) and fid:
                meta["file_id"] = fid
            fname = data.get("name") or data.get("file_name") or data.get("filename")
            if isinstance(fname, str) and fname:
                meta["file_name"] = fname
            mime = data.get("mime_type") or data.get("content_type")
            if isinstance(mime, str) and mime:
                meta["mime_type"] = mime
        return meta

    @classmethod
    def extract_presigned_uploads(
        cls,
        flow: http.HTTPFlow,
        meta: dict[str, Any] | None = None,
    ) -> list[PresignedUpload]:
        if flow.response is None:
            return []
        try:
            body = decode_response_body(flow.response)
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return []
        req_meta = meta or {}
        entries = _collect_kimi_urls_and_files(
            data,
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
                raise ValueError("Kimi multipart upload missing file part")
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
        raise ValueError("Empty Kimi upload body")

    def _parse_conversation(self, flow: http.HTTPFlow, host: str) -> ParsedRequest:
        raw = decode_request_body(flow.request)
        frames = _decode_connect_frames(raw)
        if not frames:
            raise ValueError("Kimi completion payload could not be parsed")
        data = frames[0]

        history: list[HistoryItem] = []
        file_ids: list[str] = []
        prompt_text = ""

        # Classic /api/chat/.../completion/stream
        msgs = data.get("messages")
        if isinstance(msgs, list) and msgs:
            turns: list[tuple[str, str]] = []
            for m in msgs:
                if isinstance(m, dict):
                    role = str(m.get("role") or "user")
                    txt, fids = extract_content_text_and_files(m.get("content") or m.get("text"))
                    turns.append((role, txt))
                    file_ids.extend(fids)
            if turns:
                last_user = next((i for i in range(len(turns) - 1, -1, -1) if turns[i][0] == "user"), len(turns) - 1)
                prompt_text = turns[last_user][1]
                history = [HistoryItem(role=r, text=t) for i, (r, t) in enumerate(turns) if i != last_user]

        # Connect-RPC /apiv2/kimi.gateway.chat.v1.ChatService/Chat
        message_obj = data.get("message")
        if isinstance(message_obj, dict):
            blocks = message_obj.get("blocks")
            if isinstance(blocks, list):
                block_texts: list[str] = []
                for blk in blocks:
                    if not isinstance(blk, dict):
                        continue
                    txt_obj = blk.get("text")
                    if isinstance(txt_obj, dict) and isinstance(txt_obj.get("content"), str):
                        block_texts.append(txt_obj["content"])
                    elif isinstance(blk.get("content"), str):
                        block_texts.append(blk["content"])
                    file_obj = blk.get("file")
                    if isinstance(file_obj, dict):
                        fid = file_obj.get("id") or file_obj.get("file_id") or file_obj.get("fileId")
                        if isinstance(fid, str) and fid:
                            file_ids.append(fid)
                if block_texts and not prompt_text:
                    prompt_text = "\n".join(block_texts)
            if not prompt_text and isinstance(message_obj.get("content"), str):
                prompt_text = message_obj["content"]

        for key in ("prompt", "query", "text"):
            if not prompt_text and isinstance(data.get(key), str):
                prompt_text = data[key]

        for key in ("refs", "refs_file", "file_ids", "files", "attachments"):
            vals = data.get(key)
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, str) and item:
                        file_ids.append(item)
                    elif isinstance(item, dict):
                        fid = item.get("id") or item.get("file_id") or item.get("object_name")
                        if isinstance(fid, str) and fid:
                            file_ids.append(fid)

        conv_id = data.get("chat_id") or data.get("chatId") or data.get("conversation_id")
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
            conversation_id=str(conv_id) if isinstance(conv_id, str) else None,
            model=str(data.get("model") or "kimi"),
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

        found: list[str] = []

        def _walk(node: Any) -> None:
            if isinstance(node, list):
                for item in node:
                    _walk(item)
            elif isinstance(node, dict):
                for k in ("id", "file_id", "fileId", "object_name"):
                    v = node.get(k)
                    if isinstance(v, str) and v:
                        found.append(v)
                for v in node.values():
                    if isinstance(v, (dict, list)):
                        _walk(v)

        _walk(data)
        return list(dict.fromkeys(found))

    def reply(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow,
    ) -> http.Response | None:
        directive = VerdictDirective.from_any(verdict)
        text = directive.render_text()
        ct = flow.request.headers.get("content-type", "").lower()
        path = request_path(flow).lower()

        fake_id = f"kimi-{uuid4().hex[:12]}"
        self._record_fake_ids(flow, [fake_id])

        if "connect+" in ct or "/apiv2/" in path:
            if "connect+" in ct:
                req_frames = _decode_connect_frames(decode_request_body(flow.request))
                req_obj = req_frames[0] if req_frames else {}
                chat_id = str(req_obj.get("chat_id") or req_obj.get("chatId") or uuid4())
                user_msg_id = str(uuid4())
                asst_msg_id = fake_id
                now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                frames = [
                    _encode_connect_frame(
                        {
                            "op": "set",
                            "eventOffset": 1,
                            "chat": {"id": chat_id, "name": "Security Gateway", "createTime": now_iso},
                        }
                    ),
                    _encode_connect_frame(
                        {
                            "op": "set",
                            "mask": "message",
                            "eventOffset": 2,
                            "message": {
                                "id": user_msg_id,
                                "parentId": chat_id,
                                "role": "user",
                                "status": "MESSAGE_STATUS_COMPLETED",
                                "scenario": "SCENARIO_CHAT",
                                "createTime": now_iso,
                            },
                        }
                    ),
                    _encode_connect_frame(
                        {
                            "op": "set",
                            "mask": "message",
                            "eventOffset": 3,
                            "message": {
                                "id": asst_msg_id,
                                "parentId": user_msg_id,
                                "role": "assistant",
                                "status": "MESSAGE_STATUS_GENERATING",
                                "scenario": "SCENARIO_CHAT",
                                "createTime": now_iso,
                                "isGoal": False,
                            },
                        }
                    ),
                    _encode_connect_frame(
                        {
                            "op": "set",
                            "mask": "block.text",
                            "eventOffset": 4,
                            "block": {
                                "id": "1",
                                "parentId": "",
                                "messageId": asst_msg_id,
                                "text": {"content": text},
                                "createTime": now_iso,
                            },
                        }
                    ),
                    _encode_connect_frame(
                        {
                            "op": "set",
                            "mask": "message.status",
                            "eventOffset": 5,
                            "message": {"id": asst_msg_id, "status": "MESSAGE_STATUS_COMPLETED"},
                        }
                    ),
                    _encode_connect_frame({"eventOffset": 6, "done": {}}),
                    _encode_connect_frame({}, flags=2),
                ]
                body = b"".join(frames)
                return http.Response.make(
                    200,
                    body,
                    {
                        "Content-Type": "application/connect+json",
                        "Cache-Control": "no-store",
                        "Content-Length": str(len(body)),
                    },
                )
            return make_json_response({"text": text, "message": {"content": text}, "done": True})

        chunks = [
            f"data: {json.dumps({'event': 'cmpl', 'text': text}, ensure_ascii=False)}\n\n",
            f"data: {json.dumps({'event': 'all_done'})}\n\n",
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
                "error_type": "invalid_request",
                "message": text,
                "error": {"message": text},
            },
            status=400,
        )

    def validate_reply(self, response: http.Response, flow: http.HTTPFlow | None = None) -> bool:
        body = response.raw_content or b""
        ct = response.headers.get("content-type", "").lower()
        if response.status_code >= 400:
            try:
                data = json.loads(body.decode("utf-8"))
                return isinstance(data, dict) and isinstance(data.get("message"), str)
            except (ValueError, UnicodeDecodeError):
                return False
        if "connect+json" in ct:
            frames = _decode_connect_frames(body)
            return any("block" in f or "done" in f for f in frames)
        if "text/event-stream" in ct:
            events = parse_sse_events(body)
            return bool(events) and any("cmpl" in data or "all_done" in data for _, data in events)
        return False
