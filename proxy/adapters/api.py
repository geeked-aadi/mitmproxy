"""Documented LLM API adapter for api.openai.com, api.anthropic.com, and generativelanguage.googleapis.com."""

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


class ApiAdapter(SiteAdapter):
    """Adapter for documented REST/SSE APIs (OpenAI, Anthropic, Gemini API, DeepSeek API, Moonshot/Kimi API)."""

    site: ClassVar[SiteName] = "api"
    hosts: ClassVar[frozenset[str]] = frozenset(
        {
            "api.openai.com",
            "api.anthropic.com",
            "generativelanguage.googleapis.com",
            "api.deepseek.com",
            "api.moonshot.cn",
            "api.moonshot.ai",
        }
    )

    def match(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        if host not in self.hosts or flow.request.method.upper() != "POST":
            return False
        path = request_path(flow)
        if host in ("api.openai.com", "api.deepseek.com", "api.moonshot.cn", "api.moonshot.ai"):
            return path in (
                "/v1/chat/completions",
                "/chat/completions",
                "/v1/responses",
                "/v1/completions",
                "/v1/files",
                "/files",
            )
        if host == "api.anthropic.com":
            return path in ("/v1/messages", "/v1/files")
        if host == "generativelanguage.googleapis.com":
            return ":generatecontent" in path.lower() or ":streamgeneratecontent" in path.lower() or path.startswith("/upload/")
        return False

    def is_upload(self, flow: http.HTTPFlow) -> bool:
        host = flow.request.pretty_host.lower()
        path = request_path(flow)
        if host in ("api.openai.com", "api.anthropic.com", "api.deepseek.com", "api.moonshot.cn", "api.moonshot.ai"):
            return path in ("/v1/files", "/files")
        if host == "generativelanguage.googleapis.com":
            return path.startswith("/upload/")
        return False

    def parse(self, flow: http.HTTPFlow) -> list[ParsedRequest]:
        host = flow.request.pretty_host.lower()
        if self.is_upload(flow):
            return self._parse_upload(flow, host)
        data = parse_json_body(flow.request)
        if not isinstance(data, dict):
            raise ValueError("API prompt payload must be a JSON object")

        if host in ("api.openai.com", "api.deepseek.com", "api.moonshot.cn", "api.moonshot.ai"):
            return [self._parse_openai_prompt(flow, host, data)]
        if host == "api.anthropic.com":
            return [self._parse_anthropic_prompt(flow, host, data)]
        return [self._parse_gemini_api_prompt(flow, host, data)]

    def _parse_upload(self, flow: http.HTTPFlow, host: str) -> list[ParsedRequest]:
        body = decode_request_body(flow.request)
        ct = flow.request.headers.get("content-type", "")
        client_ip = get_client_ip(flow)

        if "multipart/" in ct.lower():
            parts = parse_multipart_body(ct, body)
            file_parts = [p for p in parts if p.filename is not None or p.field_name == "file"]
            if not file_parts:
                raise ValueError("No file part found in multipart upload")
            results: list[ParsedRequest] = []
            for part in file_parts:
                name = part.filename or "upload.bin"
                results.append(
                    ParsedRequest(
                        scan_request=ScanRequest(
                            kind="file",
                            client_ip=client_ip,
                            host=host,
                            site=self.site,
                            file=FileMeta(
                                name=name,
                                mime=part.content_type,
                                size=len(part.data),
                                sha256=sha256_hex(part.data),
                            ),
                        ),
                        raw_bytes=part.data,
                    )
                )
            return results

        if host == "generativelanguage.googleapis.com" and body:
            name = flow.request.headers.get("x-goog-upload-file-name") or "upload.bin"
            mime = ct or "application/octet-stream"
            return [
                ParsedRequest(
                    scan_request=ScanRequest(
                        kind="file",
                        client_ip=client_ip,
                        host=host,
                        site=self.site,
                        file=FileMeta(
                            name=name,
                            mime=mime,
                            size=len(body),
                            sha256=sha256_hex(body),
                        ),
                    ),
                    raw_bytes=body,
                )
            ]
        raise ValueError("Unsupported upload format for API adapter")

    def _parse_openai_prompt(self, flow: http.HTTPFlow, host: str, data: dict[str, Any]) -> ParsedRequest:
        path = request_path(flow)
        history: list[HistoryItem] = []
        file_ids: list[str] = []
        latest_text = ""

        if path == "/v1/completions":
            prompt_val = data.get("prompt", "")
            latest_text = "\n".join(str(x) for x in prompt_val) if isinstance(prompt_val, list) else str(prompt_val)
        elif path == "/v1/responses":
            instructions = data.get("instructions")
            if isinstance(instructions, str) and instructions:
                history.append(HistoryItem(role="system", text=instructions))
            inp = data.get("input")
            if isinstance(inp, str):
                latest_text = inp
            elif isinstance(inp, list):
                latest_text, history_extra, file_ids = self._extract_message_list(inp)
                history.extend(history_extra)
        else:
            msgs = data.get("messages")
            if not isinstance(msgs, list) or not msgs:
                raise ValueError("OpenAI chat/completions missing messages list")
            latest_text, history, file_ids = self._extract_message_list(msgs)

        return ParsedRequest(
            scan_request=ScanRequest(
                kind="prompt",
                client_ip=get_client_ip(flow),
                host=host,
                site=self.site,
                prompt=PromptPayload(text=latest_text, history=history, file_ids=file_ids),
            ),
            model=str(data.get("model") or "gpt-4o"),
            stream=bool(data.get("stream", False)),
        )

    def _parse_anthropic_prompt(self, flow: http.HTTPFlow, host: str, data: dict[str, Any]) -> ParsedRequest:
        history: list[HistoryItem] = []
        system_val = data.get("system")
        if system_val is not None:
            sys_text, sys_files = extract_content_text_and_files(system_val)
            if sys_text:
                history.append(HistoryItem(role="system", text=sys_text))
        else:
            sys_files = []

        msgs = data.get("messages")
        if not isinstance(msgs, list) or not msgs:
            raise ValueError("Anthropic messages request missing messages list")

        latest_text, msg_history, msg_files = self._extract_message_list(msgs)
        history.extend(msg_history)
        all_files = list(dict.fromkeys([*sys_files, *msg_files]))

        return ParsedRequest(
            scan_request=ScanRequest(
                kind="prompt",
                client_ip=get_client_ip(flow),
                host=host,
                site=self.site,
                prompt=PromptPayload(text=latest_text, history=history, file_ids=all_files),
            ),
            model=str(data.get("model") or "claude-3-5-sonnet-latest"),
            stream=bool(data.get("stream", False)),
        )

    def _parse_gemini_api_prompt(self, flow: http.HTTPFlow, host: str, data: dict[str, Any]) -> ParsedRequest:
        history: list[HistoryItem] = []
        sys_inst = data.get("systemInstruction") or data.get("system_instruction")
        all_files: list[str] = []
        if isinstance(sys_inst, dict):
            sys_text, sys_files = extract_content_text_and_files(sys_inst.get("parts"))
            if sys_text:
                history.append(HistoryItem(role="system", text=sys_text))
            all_files.extend(sys_files)

        contents = data.get("contents")
        if not isinstance(contents, list) or not contents:
            raise ValueError("Gemini API request missing contents list")

        extracted_turns: list[tuple[str, str]] = []
        for entry in contents:
            if isinstance(entry, dict):
                role = str(entry.get("role") or "user")
                txt, fids = extract_content_text_and_files(entry.get("parts"))
                extracted_turns.append((role, txt))
                all_files.extend(fids)
        if not extracted_turns:
            raise ValueError("No valid turns in Gemini API contents")

        latest_text = extracted_turns[-1][1]
        for role, txt in extracted_turns[:-1]:
            history.append(HistoryItem(role=role, text=txt))

        path = request_path(flow)
        is_stream = ":streamgeneratecontent" in path.lower() or flow.request.query.get("alt") == "sse"

        return ParsedRequest(
            scan_request=ScanRequest(
                kind="prompt",
                client_ip=get_client_ip(flow),
                host=host,
                site=self.site,
                prompt=PromptPayload(
                    text=latest_text,
                    history=history,
                    file_ids=list(dict.fromkeys(all_files)),
                ),
            ),
            stream=is_stream,
        )

    @staticmethod
    def _extract_message_list(msgs: list[Any]) -> tuple[str, list[HistoryItem], list[str]]:
        turns: list[tuple[str, str]] = []
        file_ids: list[str] = []
        for msg in msgs:
            if isinstance(msg, str):
                turns.append(("user", msg))
                continue
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "user")
            content = msg.get("content") if "content" in msg else msg.get("text")
            txt, fids = extract_content_text_and_files(content)
            turns.append((role, txt))
            file_ids.extend(fids)

        if not turns:
            return "", [], list(dict.fromkeys(file_ids))

        # Prefer the last user message as the active prompt; anything before it is history
        last_user_idx = -1
        for idx in range(len(turns) - 1, -1, -1):
            if turns[idx][0] == "user":
                last_user_idx = idx
                break
        target_idx = last_user_idx if last_user_idx != -1 else len(turns) - 1
        latest_text = turns[target_idx][1]
        history = [HistoryItem(role=r, text=t) for i, (r, t) in enumerate(turns) if i != target_idx]
        return latest_text, history, list(dict.fromkeys(file_ids))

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
        for key in ("messages", "input"):
            items = data.get(key)
            if isinstance(items, list):
                filtered = [
                    m for m in items if not (isinstance(m, dict) and m.get("id") in fake_ids)
                ]
                if len(filtered) != len(items):
                    data[key] = filtered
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
        host = flow.request.pretty_host.lower()
        path = request_path(flow)

        body_dict: dict[str, Any] = {}
        try:
            parsed = parse_json_body(flow.request)
            if isinstance(parsed, dict):
                body_dict = parsed
        except ValueError:
            pass

        model = directive.model or str(body_dict.get("model") or "gateway-policy")
        stream = bool(body_dict.get("stream", False))
        fake_id = f"pgw-{uuid4().hex[:16]}"
        self._record_fake_ids(flow, [fake_id])

        if host == "api.anthropic.com":
            msg_id = f"msg_{fake_id}"
            if stream:
                chunks = [
                    f"event: message_start\ndata: {json.dumps({'type': 'message_start', 'message': {'id': msg_id, 'type': 'message', 'role': 'assistant', 'model': model, 'content': [], 'stop_reason': None, 'stop_sequence': None, 'usage': {'input_tokens': 0, 'output_tokens': 0}}})}\n\n",
                    f"event: content_block_start\ndata: {json.dumps({'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'text', 'text': ''}})}\n\n",
                    f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': text}})}\n\n",
                    f"event: content_block_stop\ndata: {json.dumps({'type': 'content_block_stop', 'index': 0})}\n\n",
                    f"event: message_delta\ndata: {json.dumps({'type': 'message_delta', 'delta': {'stop_reason': 'end_turn', 'stop_sequence': None}, 'usage': {'output_tokens': 1}})}\n\n",
                    f"event: message_stop\ndata: {json.dumps({'type': 'message_stop'})}\n\n",
                ]
                return make_sse_response(chunks)
            return make_json_response(
                {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [{"type": "text", "text": text}],
                    "stop_reason": "end_turn",
                    "stop_sequence": None,
                    "usage": {"input_tokens": 0, "output_tokens": 1},
                }
            )

        if host == "generativelanguage.googleapis.com":
            payload = {
                "candidates": [
                    {
                        "content": {"role": "model", "parts": [{"text": text}]},
                        "finishReason": "STOP",
                        "index": 0,
                    }
                ]
            }
            if ":streamgeneratecontent" in path.lower() and flow.request.query.get("alt") == "sse":
                return make_sse_response([f"data: {json.dumps(payload)}\n\n"])
            return make_json_response(payload)

        # OpenAI API
        now = int(time.time())
        if path == "/v1/responses":
            resp_id = f"resp_{fake_id}"
            msg_id = f"msg_{fake_id}"
            resp_obj = {
                "id": resp_id,
                "object": "response",
                "created_at": now,
                "status": "completed",
                "model": model,
                "output": [
                    {
                        "id": msg_id,
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{"type": "output_text", "text": text, "annotations": []}],
                    }
                ],
            }
            if stream:
                chunks = [
                    f"event: response.output_text.delta\ndata: {json.dumps({'type': 'response.output_text.delta', 'item_id': msg_id, 'output_index': 0, 'content_index': 0, 'delta': text})}\n\n",
                    f"event: response.completed\ndata: {json.dumps({'type': 'response.completed', 'response': resp_obj})}\n\n",
                ]
                return make_sse_response(chunks)
            return make_json_response(resp_obj)

        cmpl_id = f"chatcmpl-{fake_id}"
        if stream:
            chunk1 = {
                "id": cmpl_id,
                "object": "chat.completion.chunk",
                "created": now,
                "model": model,
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": text}, "finish_reason": None}],
            }
            chunk2 = {
                "id": cmpl_id,
                "object": "chat.completion.chunk",
                "created": now,
                "model": model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            }
            return make_sse_response(
                [
                    f"data: {json.dumps(chunk1)}\n\n",
                    f"data: {json.dumps(chunk2)}\n\n",
                    "data: [DONE]\n\n",
                ]
            )

        return make_json_response(
            {
                "id": cmpl_id,
                "object": "chat.completion",
                "created": now,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": text},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 1, "total_tokens": 1},
            }
        )

    def upload_error(
        self,
        verdict: ScanResponse | VerdictDirective | dict[str, Any] | str,
        flow: http.HTTPFlow | None = None,
    ) -> http.Response | None:
        directive = VerdictDirective.from_any(verdict)
        text = directive.render_text()
        host = flow.request.pretty_host.lower() if flow is not None else "api.openai.com"

        if host == "api.anthropic.com":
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
        if host == "generativelanguage.googleapis.com":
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
        return make_json_response(
            {
                "error": {
                    "message": text,
                    "type": "invalid_request_error",
                    "param": "file",
                    "code": "content_policy_violation",
                }
            },
            status=400,
        )

    def validate_reply(self, response: http.Response, flow: http.HTTPFlow | None = None) -> bool:
        body = response.raw_content or b""
        ct = response.headers.get("content-type", "").lower()
        if response.status_code >= 400:
            try:
                data = json.loads(body.decode("utf-8"))
                return isinstance(data, dict) and "error" in data
            except (ValueError, UnicodeDecodeError):
                return False

        if "text/event-stream" in ct:
            events = parse_sse_events(body)
            if not events:
                return False
            parsed_any = False
            for _, data_str in events:
                if data_str == "[DONE]":
                    continue
                try:
                    obj = json.loads(data_str)
                except ValueError:
                    return False
                if isinstance(obj, dict):
                    parsed_any = True
            return parsed_any

        if "application/json" in ct:
            try:
                data = json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return False
            if not isinstance(data, dict):
                return False
            return any(k in data for k in ("choices", "content", "output", "candidates"))
        return False
