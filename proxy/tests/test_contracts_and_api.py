"""Stage 1 tests: frozen contracts, body codecs, and ApiAdapter."""

from __future__ import annotations

import gzip
import json

import brotli
import pytest

from proxy.adapters.api import ApiAdapter
from proxy.body import decode_request_body, parse_multipart_body
from proxy.models import (
    BLOCKED_USER_TEXT,
    FLAGGED_REPLY_TEMPLATE,
    FilesLinkRequest,
    ProxyEvent,
    ScanRequest,
    ScanResponse,
    format_flagged_reply,
)
from proxy.tests.helpers import make_flow, make_json_flow, make_multipart_flow


def test_frozen_fixed_texts_and_contracts() -> None:
    assert (
        FLAGGED_REPLY_TEMPLATE
        == "This request is flagged ({reason}) and is not being forwarded further."
    )
    assert (
        format_flagged_reply("hidden white text")
        == "This request is flagged (hidden white text) and is not being forwarded further."
    )
    assert BLOCKED_USER_TEXT == "Access to this service has been disabled by the administrator."

    req = ScanRequest(
        request_id="req-1",
        kind="prompt",
        client_ip="10.20.4.37",
        host="api.openai.com",
        site="api",
        prompt={"text": "hello", "history": [{"role": "user", "text": "prev"}], "file_ids": []},
        file=None,
    )
    assert req.model_dump()["prompt"]["text"] == "hello"

    resp = ScanResponse(
        request_id="req-1",
        verdict="BLOCK",
        action="synthetic_reply",
        reason="tier0 hit",
        score=0.95,
        trust=0.6,
        mode="ENFORCE",
        scanned=True,
        tier0={"hit": True, "rules": ["ignore_prev"]},
        tier1=0.91,
        tier2=None,
        signals=[{"name": "tier0", "share": 1.0}],
        latency_ms=4.2,
        bad_credit=3.0,
        bad_credit_delta=1.0,
        audit_hash="abc123",
    )
    assert resp.verdict == "BLOCK"
    link = FilesLinkRequest(request_id="req-1", sha256="deadbeef", file_id="file-1")
    assert link.file_id == "file-1"
    ev = ProxyEvent(
        request_id="req-2",
        client_ip="10.20.4.37",
        host="chatgpt.com",
        site="chatgpt",
        kind="prompt",
        verdict="BLOCK",
        action="403",
        reason="403 fallback",
    )
    assert ev.action == "403"


def test_body_decodes_gzip_brotli_chunked_and_binary_multipart() -> None:
    payload = {"messages": [{"role": "user", "content": "hello world"}]}
    raw_json = json.dumps(payload).encode("utf-8")

    # gzip
    gz_flow = make_flow(
        "POST",
        "https://api.openai.com/v1/chat/completions",
        headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
        content=gzip.compress(raw_json),
    )
    assert decode_request_body(gz_flow.request) == raw_json

    # brotli
    br_flow = make_flow(
        "POST",
        "https://api.openai.com/v1/chat/completions",
        headers={"Content-Type": "application/json", "Content-Encoding": "br"},
        content=brotli.compress(raw_json),
    )
    assert decode_request_body(br_flow.request) == raw_json

    # chunked + gzip
    gz = gzip.compress(raw_json)
    mid = len(gz) // 2
    chunked = (
        f"{mid:x}\r\n".encode("ascii")
        + gz[:mid]
        + b"\r\n"
        + f"{len(gz) - mid:x}\r\n".encode("ascii")
        + gz[mid:]
        + b"\r\n0\r\n\r\n"
    )
    ch_flow = make_flow(
        "POST",
        "https://api.openai.com/v1/chat/completions",
        headers={
            "Content-Type": "application/json",
            "Transfer-Encoding": "chunked",
            "Content-Encoding": "gzip",
        },
        content=chunked,
    )
    assert decode_request_body(ch_flow.request) == raw_json

    # binary-safe multipart preserving \r\n and null bytes
    binary_pdf = b"%PDF-1.4\r\n%\xe2\xe3\xcf\xd3\r\n\x00\x01\r\n%%EOF\n"
    mp_flow = make_multipart_flow(
        "https://api.openai.com/v1/files",
        parts=[
            ("purpose", None, "text/plain", b"assistants"),
            ("file", "report.pdf", "application/pdf", binary_pdf),
        ],
    )
    parts = parse_multipart_body(
        mp_flow.request.headers["content-type"],
        decode_request_body(mp_flow.request),
    )
    assert len(parts) == 2
    assert parts[1].field_name == "file"
    assert parts[1].filename == "report.pdf"
    assert parts[1].content_type == "application/pdf"
    assert parts[1].data == binary_pdf


def test_api_adapter_openai_and_anthropic_parse_and_reply() -> None:
    adapter = ApiAdapter()

    # OpenAI chat completions streaming
    oai_flow = make_json_flow(
        "https://api.openai.com/v1/chat/completions",
        {
            "model": "gpt-4o",
            "stream": True,
            "messages": [
                {"role": "system", "content": "You are helpful."},
                {"role": "user", "content": "First question"},
                {"role": "assistant", "content": "First answer"},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Summarize attached"},
                        {"type": "file", "file": {"file_id": "file-xyz"}},
                    ],
                },
            ],
        },
    )
    assert adapter.match(oai_flow)
    assert not adapter.is_upload(oai_flow)
    items = adapter.parse(oai_flow)
    assert len(items) == 1
    sr = items[0].scan_request
    assert sr.site == "api"
    assert sr.kind == "prompt"
    assert sr.prompt is not None
    assert sr.prompt.text == "Summarize attached"
    assert [h.role for h in sr.prompt.history] == ["system", "user", "assistant"]
    assert sr.prompt.file_ids == ["file-xyz"]

    sse_resp = adapter.reply({"verdict": "BLOCK", "reason": "tier0 injection"}, oai_flow)
    assert sse_resp is not None
    assert sse_resp.status_code == 200
    assert "text/event-stream" in sse_resp.headers["content-type"]
    assert "This request is flagged (tier0 injection) and is not being forwarded further." in sse_resp.text
    assert sse_resp.text.endswith("data: [DONE]\n\n")
    assert adapter.validate_reply(sse_resp, oai_flow)

    # Anthropic messages non-streaming
    ant_flow = make_json_flow(
        "https://api.anthropic.com/v1/messages",
        {
            "model": "claude-3-5-sonnet-latest",
            "system": "Be concise.",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Check this doc"},
                        {"type": "document", "source": {"type": "file", "file_id": "file-ant-1"}},
                    ],
                }
            ],
        },
    )
    assert adapter.match(ant_flow)
    ant_items = adapter.parse(ant_flow)
    assert ant_items[0].scan_request.prompt is not None
    assert ant_items[0].scan_request.prompt.text == "Check this doc"
    assert ant_items[0].scan_request.prompt.history[0].role == "system"
    assert ant_items[0].scan_request.prompt.file_ids == ["file-ant-1"]

    ant_resp = adapter.reply({"verdict": "BLOCK", "reason": "bad prompt"}, ant_flow)
    assert ant_resp is not None
    assert ant_resp.status_code == 200
    data = json.loads(ant_resp.text)
    assert data["type"] == "message"
    assert data["content"][0]["text"] == (
        "This request is flagged (bad prompt) and is not being forwarded further."
    )
    assert adapter.validate_reply(ant_resp, ant_flow)

    # OpenAI upload error
    up_flow = make_multipart_flow(
        "https://api.openai.com/v1/files",
        parts=[("file", "bad.pdf", "application/pdf", b"%PDF-bad")],
    )
    assert adapter.match(up_flow)
    assert adapter.is_upload(up_flow)
    err = adapter.upload_error({"verdict": "BLOCK", "reason": "hidden text"}, up_flow)
    assert err is not None
    assert err.status_code == 400
    assert adapter.validate_reply(err, up_flow)
    err_json = json.loads(err.text)
    assert "hidden text" in err_json["error"]["message"]
