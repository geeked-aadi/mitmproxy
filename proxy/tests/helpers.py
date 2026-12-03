"""Shared pytest test builders for mitmproxy HTTPFlows and stub addon wiring."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

import httpx
from mitmproxy import http
from mitmproxy.test import tflow

from proxy.adapters.registry import AdapterRegistry
from proxy.addon import PromptInjectionAddon
from proxy.config import ProxyConfig
from proxy.gateway_client import GatewayClient
from proxy.state import ConversationState
from proxy.stubs.blocklist_stub import StubBlockList
from proxy.stubs.stub_gateway import StubGatewayState, create_stub_gateway_app


def make_flow(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    content: bytes | str = b"",
    client_ip: str = "10.20.4.37",
) -> http.HTTPFlow:
    """Create a mitmproxy HTTPFlow with realistic request fields and client IP."""
    parsed = urlparse(url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    raw_bytes = content.encode("utf-8") if isinstance(content, str) else content
    hdrs: list[tuple[bytes, bytes]] = [(b"host", host.encode("ascii"))]
    if headers:
        for k, v in headers.items():
            hdrs.append((k.encode("latin-1"), v.encode("latin-1")))
    if raw_bytes and not any(k.lower() == b"content-length" or k.lower() == b"transfer-encoding" for k, _ in hdrs):
        hdrs.append((b"content-length", str(len(raw_bytes)).encode("ascii")))

    flow = tflow.tflow()
    flow.client_conn.peername = (client_ip, 54321)
    flow.request = http.Request(
        host=host,
        port=port,
        method=method.encode("ascii"),
        scheme=parsed.scheme.encode("ascii"),
        authority=b"",
        path=path.encode("ascii"),
        http_version=b"HTTP/1.1",
        headers=http.Headers(hdrs),
        content=raw_bytes,
        trailers=None,
        timestamp_start=1700000000.0,
        timestamp_end=1700000000.1,
    )
    flow.response = None
    return flow


def make_json_flow(
    url: str,
    payload: Any,
    headers: dict[str, str] | None = None,
    client_ip: str = "10.20.4.37",
) -> http.HTTPFlow:
    """Build a POST JSON HTTPFlow."""
    merged = {"Content-Type": "application/json"}
    if headers:
        merged.update(headers)
    body = json.dumps(payload).encode("utf-8")
    return make_flow("POST", url, headers=merged, content=body, client_ip=client_ip)


def make_multipart_flow(
    url: str,
    parts: list[tuple[str, str | None, str, bytes]],
    boundary: str = "----pgwBoundary12345",
    client_ip: str = "10.20.4.37",
) -> http.HTTPFlow:
    """Build a multipart/form-data HTTPFlow from (field_name, filename, content_type, data) tuples."""
    buf = bytearray()
    b_bytes = boundary.encode("ascii")
    for field_name, filename, ct, data in parts:
        buf.extend(b"--" + b_bytes + b"\r\n")
        if filename is not None:
            disp = f'form-data; name="{field_name}"; filename="{filename}"'
        else:
            disp = f'form-data; name="{field_name}"'
        buf.extend(f"Content-Disposition: {disp}\r\n".encode("utf-8"))
        buf.extend(f"Content-Type: {ct}\r\n\r\n".encode("utf-8"))
        buf.extend(data)
        buf.extend(b"\r\n")
    buf.extend(b"--" + b_bytes + b"--\r\n")
    return make_flow(
        "POST",
        url,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        content=bytes(buf),
        client_ip=client_ip,
    )


def build_test_addon(
    token: str = "test-secret",
    mode: str = "ENFORCE",
    timeout_s: float = 2.0,
    registry: AdapterRegistry | None = None,
    config_overrides: dict[str, Any] | None = None,
) -> tuple[PromptInjectionAddon, StubGatewayState, StubBlockList]:
    """Create a PromptInjectionAddon wired in-process to StubGateway via ASGI transport."""
    gw_state = StubGatewayState(required_token=token, mode=mode)  # type: ignore[arg-type]
    app, gw_state = create_stub_gateway_app(gw_state)
    transport = httpx.ASGITransport(app=app)

    cfg = ProxyConfig.from_env()
    cfg.gateway_token = token
    cfg.gateway_timeout_s = timeout_s
    if config_overrides:
        for k, v in config_overrides.items():
            setattr(cfg, k, v)

    client = GatewayClient(
        base_url="http://127.0.0.1:8787",
        token=token,
        timeout_s=timeout_s,
        transport=transport,
    )
    blocklist = StubBlockList().start()
    addon = PromptInjectionAddon(
        config=cfg,
        gateway=client,
        registry=registry,
        state=ConversationState(),
        blocklist=blocklist,
    )
    return addon, gw_state, blocklist
