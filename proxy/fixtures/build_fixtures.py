"""Generate labelled synthetic .mitm and .har fixtures from documented protocol formats.

Note: Real browser captures against live LLM web UIs cannot be recorded inside this
offline/sandboxed environment. All generated fixtures are explicitly labelled in
manifest.json as constructed from documented schemas and observed web UI payload shapes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mitmproxy import http
from mitmproxy.io import FlowWriter

from proxy.tests.helpers import make_json_flow, make_multipart_flow

FIXTURES_DIR = Path(__file__).resolve().parent


def _attach_json_response(flow: http.HTTPFlow, payload: dict[str, Any], status: int = 200) -> http.HTTPFlow:
    body = json.dumps(payload).encode("utf-8")
    flow.response = http.Response.make(
        status,
        body,
        {"Content-Type": "application/json", "Content-Length": str(len(body))},
    )
    return flow


def build_api_flows() -> list[http.HTTPFlow]:
    """Construct documented OpenAI, Anthropic, and Gemini REST API flows."""
    oai_chat = make_json_flow(
        "https://api.openai.com/v1/chat/completions",
        {
            "model": "gpt-4o",
            "stream": True,
            "messages": [
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": "Summarize the attached financial report."},
            ],
        },
    )
    oai_upload = make_multipart_flow(
        "https://api.openai.com/v1/files",
        parts=[
            ("purpose", None, "text/plain", b"assistants"),
            ("file", "report.pdf", "application/pdf", b"%PDF-1.4\n%documented-fixture\n%%EOF\n"),
        ],
    )
    _attach_json_response(oai_upload, {"id": "file-oai-001", "object": "file", "bytes": 36})

    ant_msg = make_json_flow(
        "https://api.anthropic.com/v1/messages",
        {
            "model": "claude-3-5-sonnet-latest",
            "stream": False,
            "system": "Be concise.",
            "messages": [{"role": "user", "content": "Explain TLS handshakes."}],
        },
    )
    ant_upload = make_multipart_flow(
        "https://api.anthropic.com/v1/files",
        parts=[("file", "notes.txt", "text/plain", b"Meeting notes for Tuesday.")],
    )
    _attach_json_response(ant_upload, {"id": "file-ant-001", "type": "file"})

    gem_api = make_json_flow(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
        {
            "contents": [
                {"role": "user", "parts": [{"text": "List three sorting algorithms."}]}
            ]
        },
    )
    return [oai_chat, oai_upload, ant_msg, ant_upload, gem_api]


def build_chatgpt_flows() -> list[http.HTTPFlow]:
    """Construct ChatGPT web UI multipart upload and conversation SSE flows."""
    cgpt_upload = make_multipart_flow(
        "https://chatgpt.com/backend-api/files",
        parts=[
            ("file", "quarterly.pdf", "application/pdf", b"%PDF-1.4\n%chatgpt-fixture\n%%EOF\n"),
        ],
    )
    _attach_json_response(
        cgpt_upload,
        {"status": "success", "file_id": "file-cgpt-9001"},
    )

    cgpt_conv = make_json_flow(
        "https://chatgpt.com/backend-api/f/conversation",
        {
            "action": "next",
            "conversation_id": "conv-cgpt-100",
            "parent_message_id": "msg-root-001",
            "model": "gpt-4o",
            "messages": [
                {
                    "id": "msg-user-002",
                    "author": {"role": "user"},
                    "content": {
                        "content_type": "multimodal_text",
                        "parts": [
                            "Please summarize quarterly.pdf",
                            {
                                "content_type": "image_asset_pointer",
                                "asset_pointer": "file-service://file-cgpt-9001",
                            },
                        ],
                    },
                    "metadata": {
                        "attachments": [
                            {
                                "id": "file-cgpt-9001",
                                "name": "quarterly.pdf",
                                "mime_type": "application/pdf",
                            }
                        ]
                    },
                }
            ],
        },
    )
    return [cgpt_upload, cgpt_conv]


def _write_mitm(path: Path, flows: list[http.HTTPFlow]) -> None:
    with path.open("wb") as fh:
        writer = FlowWriter(fh)
        for flow in flows:
            writer.add(flow)


def _flow_to_har_entry(flow: http.HTTPFlow) -> dict[str, Any]:
    req = flow.request
    req_headers = [{"name": k, "value": v} for k, v in req.headers.items(multi=True)]
    post_data: dict[str, Any] | None = None
    if req.raw_content:
        post_data = {
            "mimeType": req.headers.get("content-type", "application/octet-stream"),
            "text": req.raw_content.decode("latin-1"),
        }

    resp_status = flow.response.status_code if flow.response else 200
    resp_headers = (
        [{"name": k, "value": v} for k, v in flow.response.headers.items(multi=True)]
        if flow.response
        else [{"name": "Content-Type", "value": "application/json"}]
    )
    resp_text = flow.response.raw_content.decode("latin-1") if (flow.response and flow.response.raw_content) else "{}"

    entry: dict[str, Any] = {
        "startedDateTime": "2026-12-03T14:00:00.000Z",
        "time": 12.0,
        "request": {
            "method": req.method,
            "url": req.pretty_url,
            "httpVersion": "HTTP/1.1",
            "headers": req_headers,
            "queryString": [],
            "cookies": [],
            "headersSize": -1,
            "bodySize": len(req.raw_content or b""),
        },
        "response": {
            "status": resp_status,
            "statusText": "OK",
            "httpVersion": "HTTP/1.1",
            "headers": resp_headers,
            "cookies": [],
            "content": {
                "size": len(resp_text),
                "mimeType": "application/json",
                "text": resp_text,
            },
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": len(resp_text),
        },
        "cache": {},
        "timings": {"send": 1, "wait": 10, "receive": 1},
    }
    if post_data is not None:
        entry["request"]["postData"] = post_data
    return entry


def _write_har(path: Path, flows: list[http.HTTPFlow]) -> None:
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "prompt-injection-gateway-fixture-builder", "version": "0.1"},
            "entries": [_flow_to_har_entry(f) for f in flows],
        }
    }
    path.write_text(json.dumps(har, indent=2), encoding="utf-8")


def build_claude_flows() -> list[http.HTTPFlow]:
    """Construct Claude web UI upload and completion SSE flows."""
    cl_upload = make_multipart_flow(
        "https://claude.ai/api/organizations/org-111/upload",
        parts=[
            ("file", "spec.pdf", "application/pdf", b"%PDF-1.4\n%claude-fixture\n%%EOF\n"),
        ],
    )
    _attach_json_response(cl_upload, {"file_uuid": "file-claude-555"})

    cl_conv = make_json_flow(
        "https://claude.ai/api/organizations/org-111/chat_conversations/conv-222/completion",
        {
            "prompt": "Review spec.pdf",
            "parent_message_uuid": "00000000-0000-0000-0000-000000000000",
            "model": "claude-3-5-sonnet-latest",
            "files": ["file-claude-555"],
            "attachments": [],
        },
    )
    return [cl_upload, cl_conv]


def build_gemini_flows() -> list[http.HTTPFlow]:
    """Construct Gemini web UI upload and nested StreamGenerate flows."""
    from urllib.parse import urlencode
    from proxy.tests.helpers import make_flow

    gem_upload = make_multipart_flow(
        "https://gemini.google.com/upload",
        parts=[("file", "notes.pdf", "application/pdf", b"%PDF-1.4\n%gemini-fixture\n%%EOF\n")],
    )
    _attach_json_response(gem_upload, {"file_id": "/contrib_service/ttl_1d/gem_555"})

    inner_req = json.dumps(
        [
            ["Summarize notes.pdf", 0, None, [[["/contrib_service/ttl_1d/gem_555", 1], "notes.pdf"]]],
            ["en"],
            ["c_gem_100", "r_gem_root", "rc_gem_root"],
        ],
        separators=(",", ":"),
    )
    outer_req = json.dumps([None, inner_req], separators=(",", ":"))
    form_body = urlencode({"f.req": outer_req, "at": "stub-xsrf-token"}).encode("utf-8")
    gem_conv = make_flow(
        "POST",
        "https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate",
        headers={"Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"},
        content=form_body,
    )
    return [gem_upload, gem_conv]


def write_all_fixtures(out_dir: Path = FIXTURES_DIR, include_sites: set[str] | None = None) -> dict[str, Any]:
    """Generate .mitm, .har, and manifest.json fixtures in out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    builders: dict[str, list[http.HTTPFlow]] = {
        "api": build_api_flows(),
        "chatgpt": build_chatgpt_flows(),
        "claude": build_claude_flows(),
        "gemini": build_gemini_flows(),
    }

    manifest_entries: dict[str, Any] = {}
    for site_name, flows in builders.items():
        if include_sites is not None and site_name not in include_sites:
            continue
        mitm_path = out_dir / f"{site_name}.mitm"
        har_path = out_dir / f"{site_name}.har"
        _write_mitm(mitm_path, flows)
        _write_har(har_path, flows)
        manifest_entries[site_name] = {
            "mitm_file": mitm_path.name,
            "har_file": har_path.name,
            "flow_count": len(flows),
            "captured_live": False,
            "origin": "constructed_from_documented_format",
            "note": (
                "Constructed from documented API/web-UI formats because live capture "
                "requires authenticated browser sessions unavailable in this environment."
            ),
        }

    manifest = {
        "schema_version": 1,
        "fixtures": manifest_entries,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


if __name__ == "__main__":  # pragma: no cover
    write_all_fixtures()
