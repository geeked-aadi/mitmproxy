"""DeepSeek web UI adapter (chat.deepseek.com)."""

from __future__ import annotations

import json
import re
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

_DEEPSEEK_UPLOAD_RE = re.compile(
    r"^/api/v0/file/upload(?:_file)?/?$",
    re.IGNORECASE,
)
_DEEPSEEK_CONV_RE = re.compile(
    r"^/api/v0/chat/(?:completion|completions|regenerate|edit_message|continue)/?$",
    re.IGNORECASE,
)
_DEEPSEEK_BENIGN_PREFIXES = (
    "/api/v0/chat_session/",
    "/api/v0/chat/create_pow_challenge",
    "/api/v0/chat/stop_stream",
    "/api/v0/file/fetch_files",
    "/api/v0/file/parse",
    "/api/v0/users/",
    "/api/v0/client/",
    "/api/v0/clientlog/",
    "/api/v0/telemetry",
    "/api/v0/ip_to_country",
)


class DeepSeekAdapter(SiteAdapter):
    """Adapter for chat.deepseek.com web UI uploads and SSE chat completions."""

    site: ClassVar[SiteName] = "api"
    hosts: ClassVar[frozenset[str]] = frozenset({"chat.deepseek.com"})

    def match(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        if host not in self.hosts or flow.request.method.upper() != "POST":
            return False
        path = request_path(flow)
        return bool(_DEEPSEEK_UPLOAD_RE.match(path) or _DEEPSEEK_CONV_RE.match(path))

    def is_upload(self, flow: http.HTTPFlow) -> bool:
        return bool(_DEEPSEEK_UPLOAD_RE.match(request_path(flow)))

    @classmethod
    def is_benign_control(cls, flow: http.HTTPFlow) -> bool:
        """Return True for DeepSeek UI metadata/session calls that are not prompts or uploads."""
        host = flow.request.pretty_host.lower()
        if host not in cls.hosts:
            return False
        path = request_path(flow).lower()
        return any(path.startswith(p) for p in _DEEPSEEK_BENIGN_PREFIXES)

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
                if p.filename is not None or p.field_name in ("file", "upload", "data", "document")
            ]
            if not file_parts:
                raise ValueError("DeepSeek multipart upload missing file part")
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
        raise ValueError("Empty DeepSeek upload body")

    def _parse_completion(self, flow: http.HTTPFlow, host: str) -> ParsedRequest:
        data = parse_json_body(flow.request)
        if not isinstance(data, dict):
            raise ValueError("DeepSeek completion payload must be a JSON object")

        history: list[HistoryItem] = []
        file_ids: list[str] = []
        prompt_text = ""

        if isinstance(data.get("prompt"), str):
            prompt_text = data["prompt"]
        elif isinstance(data.get("text"), str):
            prompt_text = data["text"]

        msgs = data.get("messages")
        if isinstance(msgs, list) and msgs:
            turns: list[tuple[str, str]] = []
            for m in msgs:
                if isinstance(m, dict):
                    role = str(m.get("role") or "user")
                    txt, fids = extract_content_text_and_files(m.get("content") or m.get("text"))
                    turns.append((role, txt))
                    file_ids.extend(fids)
            if not prompt_text and turns:
                last_user = next((i for i in range(len(turns) - 1, -1, -1) if turns[i][0] == "user"), len(turns) - 1)
                prompt_text = turns[last_user][1]
                history = [HistoryItem(role=r, text=t) for i, (r, t) in enumerate(turns) if i != last_user]
            else:
                history = [HistoryItem(role=r, text=t) for r, t in turns]

        for key in ("ref_file_ids", "file_ids", "files", "attachments"):
            vals = data.get(key)
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, str) and item:
                        file_ids.append(item)
                    elif isinstance(item, dict):
                        fid = item.get("id") or item.get("file_id") or item.get("biz_id")
                        if isinstance(fid, str) and fid:
                            file_ids.append(fid)

        parent_raw = data.get("parent_message_id")
        parent_id = str(parent_raw) if parent_raw is not None else None
        conv_id = data.get("chat_session_id") or data.get("conversation_id")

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
            parent_message_id=parent_id,
            conversation_id=str(conv_id) if isinstance(conv_id, str) else None,
            model=str(data.get("model") or "deepseek-chat"),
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
        found: list[str] = []
        inner = data.get("data")
        if isinstance(inner, dict):
            biz = inner.get("biz_data")
            if isinstance(biz, dict):
                fid = biz.get("id") or biz.get("file_id")
                if isinstance(fid, str) and fid:
                    found.append(fid)
            fid = inner.get("id") or inner.get("file_id")
            if isinstance(fid, str) and fid:
                found.append(fid)
        for key in ("id", "file_id"):
            val = data.get(key)
            if isinstance(val, str) and val:
                found.append(val)
        return list(dict.fromkeys(found))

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

        parent_val = data.get("parent_message_id")
        if parent_val is None or str(parent_val) not in fake_ids:
            return False

        client_ip = get_client_ip(flow)
        resolved = (
            state.resolve_real_parent(client_ip, self.site, str(parent_val))
            if state is not None
            else None
        )
        if resolved is None:
            data["parent_message_id"] = None
        elif resolved.isdigit():
            data["parent_message_id"] = int(resolved)
        else:
            data["parent_message_id"] = resolved
        set_json_request_body(flow, data)
        return True

    def reply(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow,
    ) -> http.Response | None:
        directive = VerdictDirective.from_any(verdict)
        text = directive.render_text()

        fake_req_id = 100_000_000 + (uuid4().int % 800_000_000)
        fake_resp_id = fake_req_id + 1
        self._record_fake_ids(flow, [str(fake_resp_id)])

        ready_ev = {
            "request_message_id": fake_req_id,
            "response_message_id": fake_resp_id,
            "model_type": "default",
        }
        resp_ev = {
            "v": {
                "response": {
                    "message_id": fake_resp_id,
                    "parent_id": fake_req_id,
                    "model": "",
                    "role": "ASSISTANT",
                    "thinking_enabled": False,
                    "ban_edit": False,
                    "ban_regenerate": False,
                    "status": "WIP",
                    "incomplete_message": None,
                    "accumulated_token_usage": 0,
                    "feedback": None,
                    "inserted_at": time.time(),
                    "search_enabled": False,
                    "fragments": [
                        {
                            "id": 1,
                            "type": "RESPONSE",
                            "content": text,
                            "references": [],
                            "stage_id": 1,
                        }
                    ],
                    "conversation_mode": "DEFAULT",
                    "has_pending_fragment": False,
                    "auto_continue": False,
                    "search_triggered": False,
                    "extra_search_providers": [],
                }
            }
        }
        chunks = [
            f"event: ready\ndata: {json.dumps(ready_ev, ensure_ascii=False)}\n\n",
            f"data: {json.dumps(resp_ev, ensure_ascii=False)}\n\n",
            'data: {"p":"response/status","o":"SET","v":"FINISHED"}\n\n',
            'event: close\ndata: {"click_behavior":"none","auto_resume":false}\n\n',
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
            {"code": 40001, "msg": text, "data": None},
            status=400,
        )

    def validate_reply(self, response: http.Response, flow: http.HTTPFlow | None = None) -> bool:
        body = response.raw_content or b""
        if response.status_code >= 400:
            try:
                data = json.loads(body.decode("utf-8"))
                return isinstance(data, dict) and isinstance(data.get("msg"), str)
            except (ValueError, UnicodeDecodeError):
                return False
        events = parse_sse_events(body)
        return bool(events) and any(ev_name == "close" or '"fragments"' in data for ev_name, data in events)
