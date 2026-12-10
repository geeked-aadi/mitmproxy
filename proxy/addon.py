"""mitmproxy edge addon for Prompt Injection Gateway (Agent A)."""

from __future__ import annotations

import logging
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

# Ensure monorepo root is importable when launched via `mitmdump -s proxy/addon.py`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from mitmproxy import ctx, http, tls  # noqa: E402
from mitmproxy.proxy import layers  # noqa: E402

from proxy.adapters.base import (  # noqa: E402
    SiteAdapter,
    get_client_ip,
    make_json_response,
    request_path,
    sha256_hex,
)
from proxy.adapters.chatgpt import ChatGPTAdapter  # noqa: E402
from proxy.adapters.deepseek import DeepSeekAdapter  # noqa: E402
from proxy.adapters.kimi import KimiAdapter  # noqa: E402
from proxy.adapters.registry import AdapterRegistry  # noqa: E402
from proxy.blocklist import BlockListProtocol, build_blocklist_client, extract_block_reason  # noqa: E402
from proxy.body import decode_request_body  # noqa: E402
from proxy.config import ProxyConfig, infer_site_for_host  # noqa: E402
from proxy.gateway_client import (  # noqa: E402
    GatewayClient,
    GatewayError,
    GatewayNotReadyError,
    GatewayUnreachableError,
)
from proxy.models import (  # noqa: E402
    BLOCKED_USER_TEXT,
    FileFault,
    FileMeta,
    ParsedRequest,
    ProxyEvent,
    ScanRequest,
    ScanResponse,
    VerdictDirective,
    build_prompt_fault_directive,
    clean_mime_type,
    format_flagged_reply,
    new_request_id,
)
from proxy.spool import ProxyEventSpool  # noqa: E402
from proxy.state import ConversationState, PendingUpload, PresignedUpload  # noqa: E402
from proxy.wireguard import PeerUserMap  # noqa: E402

logger = logging.getLogger("proxy.addon")
# Keep background blocklist polls from flooding mitmproxy's terminal log.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

_STATIC_EXTENSIONS = (
    ".js",
    ".mjs",
    ".css",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
)

_UPLOAD_PATH_HINTS = ("upload", "file", "files", "attachment", "attachments", "media", "asset")

_TELEMETRY_PREFIXES = (
    "/ces/",
    "/cdn-cgi/",
    "/_next/",
    "/edge-api/",
    "/backend-api/sentinel/",
    "/backend-api/bazaar/",
    "/backend-api/chat/frontend/",
)
_TELEMETRY_SEGMENTS = frozenset(
    {
        "events",
        "telemetry",
        "statsc",
        "sentinel",
        "log_event",
        "analytics",
        "metrics",
        "ping",
        "logging",
        "logs",
        "performance",
        "browser-reports",
    }
)
_TELEMETRY_SUFFIXES = (
    "/conversation/prepare",
    "/conversation/updates",
    "/conversation/init",
    "/conversation/implicit_message_feedback",
    "/chat-requirements/prepare",
    "/chat-requirements/finalize",
    "/file_upload_action_suggestions",
    "/page-view",
    "/app-entry",
    "/generate_204",
)
_CONTENT_RANGE_RE = re.compile(r"^\s*bytes\s+(\d+)-(\d+)/(\d+|\*)\s*$", re.IGNORECASE)


def _is_telemetry_path(path: str) -> bool:
    if any(path.startswith(prefix) for prefix in _TELEMETRY_PREFIXES):
        return True
    if any(path.endswith(suffix) for suffix in _TELEMETRY_SUFFIXES):
        return True
    segments = [seg for seg in path.split("/") if seg]
    return any(seg in _TELEMETRY_SEGMENTS for seg in segments)


def _parse_content_range(header: str) -> tuple[int, int, int | None] | None:
    m = _CONTENT_RANGE_RE.match(header or "")
    if not m:
        return None
    start = int(m.group(1))
    end = int(m.group(2))
    total = None if m.group(3) == "*" else int(m.group(3))
    return start, end, total


def _parse_azure_blocklist(raw: bytes) -> list[str]:
    if not raw:
        return []
    try:
        root = ET.fromstring(raw.decode("utf-8", errors="replace"))
    except ET.ParseError:
        return []
    return [elem.text.strip() for elem in root if elem.text and elem.text.strip()]


def _plain_403(message: str) -> http.Response:
    """Return a plain 403 Forbidden response."""
    body = message.encode("utf-8")
    return http.Response.make(
        403,
        body,
        {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
            "Content-Length": str(len(body)),
        },
    )


def _looks_like_upload(flow: http.HTTPFlow, adapter: SiteAdapter | None = None) -> bool:
    """Heuristically distinguish upload requests from prompt requests for fail policy."""
    if adapter is not None:
        try:
            if adapter.is_upload(flow):
                return True
        except Exception:
            pass

    method = flow.request.method.upper()
    ct = flow.request.headers.get("content-type", "").lower()
    if method == "PUT":
        return "application/json" not in ct
    if method in ("GET", "HEAD", "OPTIONS", "DELETE") and not flow.request.raw_content:
        return False
    if "multipart/form-data" in ct or "application/octet-stream" in ct or "application/pdf" in ct:
        return True
    if flow.request.headers.get("x-goog-upload-command"):
        return True
    path = request_path(flow).lower()
    segments = [seg for seg in path.split("/") if seg]
    return any(hint in segments for hint in _UPLOAD_PATH_HINTS)


def _is_actionable_unrecognised(flow: http.HTTPFlow) -> bool:
    """Return True if an unmatched allowlisted request should trigger unscanned fail policy."""
    method = flow.request.method.upper()
    if method in ("OPTIONS", "HEAD"):
        return False

    upgrade = flow.request.headers.get("upgrade", "").lower()
    if "websocket" in upgrade:
        return True

    path = request_path(flow).lower()
    if _is_telemetry_path(path):
        return False

    if _looks_like_upload(flow, None):
        return True

    if method in ("POST", "PUT", "PATCH"):
        return True

    if any(path.endswith(ext) for ext in _STATIC_EXTENSIONS):
        return False

    # Only treat GET/DELETE as actionable if they actually carry a request body
    return bool(flow.request.raw_content)


class PromptInjectionAddon:
    """mitmproxy addon enforcing gateway inspection on allowlisted LLM hosts."""

    def __init__(
        self,
        config: ProxyConfig | None = None,
        gateway: GatewayClient | None = None,
        registry: AdapterRegistry | None = None,
        state: ConversationState | None = None,
        blocklist: BlockListProtocol | None = None,
        spool: ProxyEventSpool | None = None,
        wg_peers: PeerUserMap | None = None,
    ) -> None:
        self.config = config or ProxyConfig.from_env()
        self.gateway = gateway or GatewayClient(
            base_url=self.config.gateway_url,
            token=self.config.gateway_token,
            timeout_s=self.config.gateway_timeout_s,
        )
        self.registry = registry or AdapterRegistry()
        self.state = state or ConversationState()
        self._blocklist = blocklist
        self.spool = spool or ProxyEventSpool(self.config.spool_path)
        self.wg_peers = wg_peers or PeerUserMap(self.config.wireguard_peers_path)
        self._has_spooled = self.spool.path.is_file()

    def _get_blocklist(self) -> BlockListProtocol:
        if self._blocklist is None:
            self._blocklist = build_blocklist_client(
                url=self.config.supabase_url,
                key=self.config.supabase_key,
                users_yaml=self.config.users_yaml_path,
            )
        return self._blocklist

    def resolve_client_user(self, client_ip: str) -> str | None:
        """Resolve username for client_ip via WireGuard peer map first, then blocklist/users.yaml."""
        wg_user = self.wg_peers.user_for(client_ip)
        if wg_user:
            return wg_user
        return self._get_blocklist().user_for(client_ip)

    async def _flush_spool_if_needed(self) -> None:
        if not self._has_spooled:
            return
        sent = await self.spool.flush(self.gateway)
        if sent or not self.spool.path.is_file():
            self._has_spooled = self.spool.count() > 0

    async def _emit_event(self, event: ProxyEvent) -> None:
        """Send ProxyEvent to POST /event; spool locally if gateway is unreachable."""
        delivered = await self.gateway.post_event(event)
        if delivered:
            await self._flush_spool_if_needed()
            return
        self.spool.append(event, reason=event.reason)
        self._has_spooled = True

    @staticmethod
    def _ensure_mitm_allow_host(host: str) -> None:
        """Dynamically add a discovered presigned storage host to mitmproxy allow_hosts if active."""
        clean = host.lower().split(":")[0].strip()
        if not clean:
            return
        try:
            opts = getattr(ctx, "options", None)
            if opts is None:
                return
            current = list(getattr(opts, "allow_hosts", ()) or ())
            if not current:
                return
            pattern = rf"^{re.escape(clean)}(?::\d+)?$"
            if pattern not in current:
                opts.allow_hosts = [*current, pattern]
        except Exception:
            pass

    def running(self) -> None:
        """Start blocklist client and WireGuard peer map when mitmdump starts."""
        self._get_blocklist()
        self.wg_peers.reload()

    async def done(self) -> None:
        """Close gateway HTTP client on shutdown."""
        await self.gateway.aclose()

    def next_layer(self, nextlayer: Any) -> None:
        """In WireGuard mode, keep UDP 443 out of QUIC so browsers fall back to TCP."""
        if not (self.config.wireguard_enabled and self.config.wireguard_drop_udp_443):
            return
        if getattr(nextlayer, "layer", None) is not None:
            return
        context = getattr(nextlayer, "context", None)
        if context is None:
            return
        client = getattr(context, "client", None)
        server = getattr(context, "server", None)
        addr = getattr(server, "address", None)
        if (
            getattr(client, "transport_protocol", None) == "udp"
            and isinstance(addr, tuple)
            and len(addr) >= 2
            and addr[1] == 443
        ):
            nextlayer.layer = layers.UDPLayer(context)

    def udp_start(self, flow: Any) -> None:
        """Drop UDP port 443 in WireGuard mode so browsers fall back to TCP."""
        if not (self.config.wireguard_enabled and self.config.wireguard_drop_udp_443):
            return
        addr = getattr(getattr(flow, "server_conn", None), "address", None)
        if isinstance(addr, tuple) and len(addr) >= 2 and addr[1] == 443:
            flow.kill()

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Restrict local CA TLS interception to allowlisted, presigned-upload, and onboarding hosts."""
        sni = data.client_hello.sni
        if sni is not None and not (
            sni.lower().rstrip(".") == "mitm.it"
            or self.config.is_host_allowed(sni)
            or self.state.is_presigned_host(sni)
        ):
            data.ignore_connection = True

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        """Ensure full request buffering on allowlisted hosts and detect oversized bodies early."""
        host = flow.request.pretty_host
        is_presigned = self.state.get_presigned_upload(host, request_path(flow)) is not None
        if not (self.config.is_host_allowed(host) or is_presigned):
            return
        flow.request.stream = False
        cl_raw = flow.request.headers.get("content-length")
        if cl_raw is not None:
            try:
                if int(cl_raw) > self.config.max_body_bytes:
                    flow.metadata["proxy_oversized"] = True
                    is_upload = is_presigned or _looks_like_upload(flow, self.registry.match(flow))
                    if not is_upload and self.config.fail_policy_prompts == "closed":
                        flow.response = _plain_403("Request body exceeds maximum allowed size")
            except ValueError:
                pass

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """Enable response streaming for allowed SSE replies without waiting for completion."""
        if flow.response is None or flow.response.status_code >= 400:
            return
        host = flow.request.pretty_host
        is_presigned = self.state.is_presigned_host(host)
        if not (self.config.is_host_allowed(host) or is_presigned):
            return
        if (
            "proxy_goog_upload_start" in flow.metadata
            or "chatgpt_presign_meta" in flow.metadata
            or "kimi_presign_meta" in flow.metadata
            or self.state.has_pending_uploads(flow.id)
        ):
            return
        ct = flow.response.headers.get("content-type", "").lower()
        if "text/event-stream" in ct:
            flow.response.stream = True

    def _upload_chunk_key_path(self, flow: http.HTTPFlow, path: str) -> str:
        upload_id = flow.request.query.get("upload_id") or flow.request.query.get("uploadId") or ""
        return f"{path}?upload_id={upload_id}" if upload_id else path

    def _try_buffer_or_reassemble_upload(
        self,
        flow: http.HTTPFlow,
        *,
        client_ip: str,
        host: str,
        site: str,
        path: str,
    ) -> tuple[bool, ParsedRequest | None]:
        """Handle Google Scotty and Content-Range upload chunks.

        Returns ``(should_defer_chunk, reassembled_parsed_request)``.
        When ``should_defer_chunk`` is True, the flow is a handshake or intermediate
        chunk and should be forwarded without scanning or logging.
        """
        chunk_path = self._upload_chunk_key_path(flow, path)
        goog_cmd = flow.request.headers.get("x-goog-upload-command", "").lower()
        ct = flow.request.headers.get("content-type", "")

        if goog_cmd:
            file_name = (
                flow.request.headers.get("x-goog-upload-file-name")
                or flow.request.headers.get("x-file-name")
                or ""
            )
            mime_type = flow.request.headers.get("x-goog-upload-header-content-type") or ct or ""
            if "finalize" not in goog_cmd:
                if "start" in goog_cmd:
                    if file_name or mime_type:
                        self.state.record_upload_meta(
                            client_ip,
                            host,
                            chunk_path,
                            file_name or "upload.bin",
                            mime_type or "application/octet-stream",
                        )
                    flow.metadata["proxy_goog_upload_start"] = (client_ip, host, chunk_path, file_name, mime_type)
                    return True, None
                if "upload" in goog_cmd:
                    body = decode_request_body(flow.request)
                    off_raw = flow.request.headers.get("x-goog-upload-offset")
                    offset = int(off_raw) if off_raw and off_raw.isdigit() else None
                    if body:
                        self.state.add_upload_chunk(client_ip, host, chunk_path, body, offset=offset)
                return True, None

            # Finalize (either "upload, finalize" or "finalize")
            meta = self.state.get_upload_meta(client_ip, host, chunk_path)
            if self.state.has_upload_chunks(client_ip, host, chunk_path):
                if "upload" in goog_cmd:
                    body = decode_request_body(flow.request)
                    off_raw = flow.request.headers.get("x-goog-upload-offset")
                    offset = int(off_raw) if off_raw and off_raw.isdigit() else None
                    if body:
                        self.state.add_upload_chunk(client_ip, host, chunk_path, body, offset=offset)
                full_bytes = self.state.pop_reassembled_upload(client_ip, host, chunk_path)
                if not full_bytes:
                    return True, None
                resolved_name = file_name or (meta[0] if meta else "upload.bin")
                resolved_mime = mime_type or (meta[1] if meta else "application/octet-stream")
                return False, ParsedRequest(
                    scan_request=ScanRequest(
                        kind="file",
                        client_ip=client_ip,
                        host=host,
                        site=site,  # type: ignore[arg-type]
                        file=FileMeta(
                            name=resolved_name,
                            mime=resolved_mime,
                            size=len(full_bytes),
                            sha256=sha256_hex(full_bytes),
                        ),
                    ),
                    raw_bytes=full_bytes,
                )
            return False, None

        cr = _parse_content_range(flow.request.headers.get("content-range", ""))
        if cr is not None:
            start, end, total = cr
            body = decode_request_body(flow.request)
            if total is not None and end + 1 < total:
                self.state.add_upload_chunk(client_ip, host, chunk_path, body, offset=start)
                return True, None
            if total is not None and end + 1 >= total and self.state.has_upload_chunks(client_ip, host, chunk_path):
                meta = self.state.get_upload_meta(client_ip, host, chunk_path)
                self.state.add_upload_chunk(client_ip, host, chunk_path, body, offset=start)
                full_bytes = self.state.pop_reassembled_upload(client_ip, host, chunk_path)
                if not full_bytes:
                    return True, None
                resolved_name = (
                    flow.request.headers.get("x-file-name")
                    or (meta[0] if meta else "upload.bin")
                )
                resolved_mime = ct or (meta[1] if meta else "application/octet-stream")
                return False, ParsedRequest(
                    scan_request=ScanRequest(
                        kind="file",
                        client_ip=client_ip,
                        host=host,
                        site=site,  # type: ignore[arg-type]
                        file=FileMeta(
                            name=resolved_name,
                            mime=resolved_mime,
                            size=len(full_bytes),
                            sha256=sha256_hex(full_bytes),
                        ),
                    ),
                    raw_bytes=full_bytes,
                )
        return False, None

    async def request(self, flow: http.HTTPFlow) -> None:
        """Inspect allowlisted upload/conversation requests via the gateway and enforce verdicts."""
        if flow.response is not None:
            return

        host = flow.request.pretty_host.lower()
        path = request_path(flow)

        if path == "/__proxy_health" and host in ("127.0.0.1", "localhost", self.config.listen_host.lower()):
            flow.response = make_json_response({"status": "ok", "proxy": True})
            return

        if flow.request.method.upper() in ("PUT", "POST"):
            presigned = self.state.get_presigned_upload(host, path)
            if presigned is not None:
                await self._handle_presigned_upload(flow, presigned)
                return

        if not self.config.is_host_allowed(host):
            return

        site = self.config.site_for_host(host) or infer_site_for_host(host)
        client_ip = get_client_ip(flow)
        adapter = self.registry.match(flow)
        is_upload = _looks_like_upload(flow, adapter)

        # 1. Blocked-user check before scanning (accept uploads, enforce on prompt send)
        block_info = self._get_blocklist().is_blocked(client_ip)
        if block_info is not None:
            if is_upload:
                await self._defer_blocked_upload(
                    flow=flow,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                    block_info=block_info,
                )
                return
            await self._handle_blocked_user(flow, adapter, client_ip, host, site, block_info)
            return

        # 2. Oversized body check (accept uploads and record fault for prompt send)
        raw_len = len(flow.request.raw_content or b"")
        if flow.metadata.get("proxy_oversized") or raw_len > self.config.max_body_bytes:
            reason = f"unscanned: body size {raw_len} exceeds limit {self.config.max_body_bytes}"
            if is_upload:
                u_name: str | None = None
                u_mime: str | None = None
                ct_raw = flow.request.headers.get("content-type", "")
                if "multipart/" in ct_raw.lower() and flow.request.raw_content:
                    try:
                        from proxy.body import decode_request_body, parse_multipart_body

                        parts = parse_multipart_body(ct_raw, decode_request_body(flow.request))
                        for part in parts:
                            if part.filename or part.field_name in ("file", "upload", "document", "data"):
                                u_name = part.filename or "upload.bin"
                                u_mime = clean_mime_type(part.content_type)
                                break
                    except Exception:
                        pass
                await self._defer_unscanned_upload(
                    flow=flow,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                    reason=reason,
                    size=raw_len,
                    file_name=u_name,
                    mime=u_mime,
                )
                return
            await self._apply_fail_policy(
                flow=flow,
                adapter=adapter,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=False,
                reason=reason,
            )
            return

        # 3. Unmatched request to an allowlisted host
        if adapter is None:
            if ChatGPTAdapter.is_presigned_control(flow):
                await self._handle_chatgpt_presign_control(flow, client_ip, host, site)
                return
            if KimiAdapter.is_presigned_control(flow):
                flow.metadata["kimi_presign_meta"] = KimiAdapter.extract_presign_request_meta(flow)
                return
            if DeepSeekAdapter.is_benign_control(flow):
                return
            if KimiAdapter.is_benign_control(flow):
                return
            if not _is_actionable_unrecognised(flow):
                return
            reason = f"unscanned: unrecognised request {flow.request.method} {path}"
            if is_upload:
                u_name: str | None = None
                u_mime: str | None = None
                ct_raw = flow.request.headers.get("content-type", "")
                if "multipart/" in ct_raw.lower() and flow.request.raw_content:
                    try:
                        from proxy.body import decode_request_body, parse_multipart_body

                        parts = parse_multipart_body(ct_raw, decode_request_body(flow.request))
                        for part in parts:
                            if part.filename or part.field_name in ("file", "upload", "document", "data"):
                                u_name = part.filename or "upload.bin"
                                u_mime = clean_mime_type(part.content_type)
                                break
                    except Exception:
                        pass
                await self._defer_unscanned_upload(
                    flow=flow,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                    reason=reason,
                    size=raw_len,
                    file_name=u_name,
                    mime=u_mime,
                )
                return
            await self._apply_fail_policy(
                flow=flow,
                adapter=None,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=False,
                reason=reason,
            )
            return

        # 3b. Handle chunked upload buffering/reassembly before adapter parsing
        if is_upload:
            defer_chunk, reassembled = self._try_buffer_or_reassemble_upload(
                flow,
                client_ip=client_ip,
                host=host,
                site=site,
                path=path,
            )
            if defer_chunk:
                return
        else:
            reassembled = None

        # 4. Strip fake message IDs issued by earlier synthetic replies before parsing/forwarding
        fake_ids = self.state.get_fake_ids(client_ip, site)
        if fake_ids:
            adapter.rewrite_request(flow, fake_ids, self.state)

        # 5. Parse flow into ScanRequest items
        if reassembled is not None:
            parsed_items = [reassembled]
        else:
            try:
                parsed_items = adapter.parse(flow)
            except Exception as exc:
                reason = f"unscanned: parse error ({exc})"
                if is_upload:
                    await self._defer_unscanned_upload(
                        flow=flow,
                        client_ip=client_ip,
                        host=host,
                        site=site,
                        reason=reason,
                        size=raw_len,
                    )
                    return
                await self._apply_fail_policy(
                    flow=flow,
                    adapter=adapter,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                    is_upload=False,
                    reason=reason,
                )
                return

        if not parsed_items:
            return

        # 6. Scan each item via the gateway
        pending_uploads: list[PendingUpload] = []
        for item in parsed_items:
            if item.scan_request.kind == "file":
                pending = await self._scan_upload_item(
                    item=item,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                    flow=flow,
                    adapter=adapter,
                )
                if pending is None:
                    return
                pending_uploads.append(pending)
                continue

            file_faults = self._collect_prompt_file_faults(item, client_ip, site)
            verdict_resp = await self._scan_prompt_item(
                flow=flow,
                adapter=adapter,
                item=item,
                file_faults=file_faults,
                client_ip=client_ip,
                host=host,
                site=site,
            )
            if verdict_resp is None:
                # Fail policy or known file-fault fallback already handled the flow
                return

            handled = await self._enforce_prompt_verdict(
                flow=flow,
                adapter=adapter,
                item=item,
                resp=verdict_resp,
                file_faults=file_faults,
                client_ip=client_ip,
                host=host,
                site=site,
            )
            if not handled:
                return

        if pending_uploads:
            self.state.add_pending_uploads(flow.id, pending_uploads)

    async def _link_file_id(self, request_id: str, sha256: str, file_id: str) -> None:
        """Record a cleared sha256 <-> file_id link locally and in the gateway."""
        self.state.record_file_link(sha256, file_id)
        try:
            await self.gateway.link_file(request_id, sha256, file_id)
        except GatewayError as exc:
            logger.warning("Failed to POST /files/link for %s: %s", file_id, exc)

    async def _handle_chatgpt_presign_control(
        self,
        flow: http.HTTPFlow,
        client_ip: str,
        host: str,
        site: str,
    ) -> None:
        """Allow ChatGPT JSON upload-reservation/finalization calls so all files attach cleanly."""
        meta = ChatGPTAdapter.extract_presign_request_meta(flow)
        flow.metadata["chatgpt_presign_meta"] = meta

    async def _handle_presigned_upload(
        self,
        flow: http.HTTPFlow,
        presigned: PresignedUpload,
    ) -> None:
        """Scan actual file bytes sent to a presigned upload URL while reassembling chunks."""
        host = flow.request.pretty_host.lower()
        path = request_path(flow)
        client_ip = get_client_ip(flow)
        site = presigned.site
        adapter = ChatGPTAdapter()

        comp = (flow.request.query.get("comp") or "").lower()
        if comp == "block":
            chunk_bytes = decode_request_body(flow.request)
            block_id = flow.request.query.get("blockid") or ""
            self.state.add_upload_chunk(client_ip, host, path, chunk_bytes, block_id=block_id)
            flow.metadata["proxy_presigned_upload"] = (host, path)
            return

        reassembled_bytes: bytes | None = None
        if comp == "blocklist":
            if self.state.has_upload_chunks(client_ip, host, path):
                block_ids = _parse_azure_blocklist(decode_request_body(flow.request))
                reassembled_bytes = self.state.pop_reassembled_upload(
                    client_ip, host, path, block_ids=block_ids or None
                )
            else:
                flow.metadata["proxy_presigned_upload"] = (host, path)
                return
        else:
            cr = _parse_content_range(flow.request.headers.get("content-range", ""))
            if cr is not None:
                start, end, total = cr
                chunk_bytes = decode_request_body(flow.request)
                if total is not None and end + 1 < total:
                    self.state.add_upload_chunk(client_ip, host, path, chunk_bytes, offset=start)
                    flow.metadata["proxy_presigned_upload"] = (host, path)
                    return
                if total is not None and end + 1 >= total and self.state.has_upload_chunks(client_ip, host, path):
                    self.state.add_upload_chunk(client_ip, host, path, chunk_bytes, offset=start)
                    reassembled_bytes = self.state.pop_reassembled_upload(client_ip, host, path)

        block_info = self._get_blocklist().is_blocked(client_ip)
        if block_info is not None:
            await self._defer_blocked_upload(
                flow=flow,
                client_ip=client_ip,
                host=host,
                site=site,
                block_info=block_info,
                file_name=presigned.file_name,
                mime=presigned.mime_type,
                file_id=presigned.file_id,
            )
            flow.metadata["proxy_presigned_upload"] = (host, path)
            return

        raw_len = len(reassembled_bytes) if reassembled_bytes is not None else len(flow.request.raw_content or b"")
        if flow.metadata.get("proxy_oversized") or raw_len > self.config.max_body_bytes:
            await self._defer_unscanned_upload(
                flow=flow,
                client_ip=client_ip,
                host=host,
                site=site,
                reason=f"unscanned: body size {raw_len} exceeds limit {self.config.max_body_bytes}",
                size=raw_len,
                file_name=presigned.file_name,
                mime=presigned.mime_type,
                file_id=presigned.file_id,
            )
            flow.metadata["proxy_presigned_upload"] = (host, path)
            return

        if reassembled_bytes is not None:
            parsed_items = [
                ParsedRequest(
                    scan_request=ScanRequest(
                        kind="file",
                        client_ip=client_ip,
                        host=host,
                        site=site,  # type: ignore[arg-type]
                        file=FileMeta(
                            name=presigned.file_name,
                            mime=presigned.mime_type,
                            size=len(reassembled_bytes),
                            sha256=sha256_hex(reassembled_bytes),
                        ),
                    ),
                    raw_bytes=reassembled_bytes,
                )
            ]
        else:
            try:
                parsed_items = adapter.parse_presigned_put(flow, presigned)
            except Exception as exc:
                await self._defer_unscanned_upload(
                    flow=flow,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                    reason=f"unscanned: parse error ({exc})",
                    size=raw_len,
                    file_name=presigned.file_name,
                    mime=presigned.mime_type,
                    file_id=presigned.file_id,
                )
                flow.metadata["proxy_presigned_upload"] = (host, path)
                return

        pending_uploads: list[PendingUpload] = []
        for item in parsed_items:
            pending = await self._scan_upload_item(
                item=item,
                client_ip=client_ip,
                host=host,
                site=site,
                presigned_file_id=presigned.file_id,
                flow=flow,
                adapter=adapter,
            )
            if pending is None:
                return
            pending_uploads.append(pending)

        if pending_uploads:
            self.state.add_pending_uploads(flow.id, pending_uploads)
            self.state.record_recent_cleared_upload(client_ip, site, pending_uploads[0])
            flow.metadata["proxy_presigned_upload"] = (host, path)

    @staticmethod
    def _attach_cors_headers(flow: http.HTTPFlow) -> None:
        if flow.response is None:
            return
        origin = flow.request.headers.get("origin")
        if origin:
            flow.response.headers["Access-Control-Allow-Origin"] = origin
            flow.response.headers["Access-Control-Allow-Credentials"] = "true"

    async def response(self, flow: http.HTTPFlow) -> None:
        """Register presigned upload URLs, record file faults, and link cleared file_ids."""
        goog_start = flow.metadata.get("proxy_goog_upload_start")
        if goog_start is not None and flow.response is not None and flow.response.status_code < 400:
            upload_url = flow.response.headers.get("x-goog-upload-url")
            if upload_url:
                from urllib.parse import parse_qs, urlparse

                parsed_url = urlparse(upload_url)
                u_host = (parsed_url.hostname or "").lower()
                u_path = parsed_url.path or "/"
                qs = parse_qs(parsed_url.query)
                uid = (qs.get("upload_id") or qs.get("uploadId") or [""])[0]
                chunk_key_path = f"{u_path}?upload_id={uid}" if uid else u_path
                c_ip, _, _, f_name, m_type = goog_start
                if u_host and (f_name or m_type):
                    self.state.record_upload_meta(
                        c_ip,
                        u_host,
                        chunk_key_path,
                        f_name or "upload.bin",
                        m_type or "application/octet-stream",
                    )

        presign_meta = flow.metadata.get("chatgpt_presign_meta")
        if presign_meta is not None and flow.response is not None and flow.response.status_code < 400:
            uploads = ChatGPTAdapter.extract_presigned_uploads(flow, presign_meta)
            for upload in uploads:
                self.state.register_presigned_upload(upload)
                self._ensure_mitm_allow_host(upload.host)

            candidate_ids = ChatGPTAdapter().extract_upload_file_ids(flow)
            req_fid = presign_meta.get("file_id")
            if isinstance(req_fid, str) and req_fid and req_fid not in candidate_ids:
                candidate_ids.append(req_fid)
            recent = self.state.get_recent_cleared_upload(get_client_ip(flow), "chatgpt")
            if recent is not None and not uploads:
                for fid in candidate_ids:
                    if recent.fault is not None:
                        if (
                            self.state.get_file_fault(fid) is None
                            and self.state.get_hash_for_file_id(fid) is None
                        ):
                            self.state.record_file_fault(fid, recent.fault)
                    elif (
                        not self.state.is_file_blocked(fid)
                        and self.state.get_hash_for_file_id(fid) is None
                    ):
                        await self._link_file_id(recent.request_id, recent.sha256, fid)

        kimi_meta = flow.metadata.get("kimi_presign_meta")
        if kimi_meta is not None and flow.response is not None and flow.response.status_code < 400:
            kimi_uploads = KimiAdapter.extract_presigned_uploads(flow, kimi_meta)
            for upload in kimi_uploads:
                self.state.register_presigned_upload(upload)
                self._ensure_mitm_allow_host(upload.host)

            candidate_ids = KimiAdapter().extract_upload_file_ids(flow)
            req_fid = kimi_meta.get("file_id")
            if isinstance(req_fid, str) and req_fid and req_fid not in candidate_ids:
                candidate_ids.append(req_fid)
            recent = self.state.get_recent_cleared_upload(get_client_ip(flow), "api")
            if recent is not None and not kimi_uploads:
                for fid in candidate_ids:
                    if recent.fault is not None:
                        if (
                            self.state.get_file_fault(fid) is None
                            and self.state.get_hash_for_file_id(fid) is None
                        ):
                            self.state.record_file_fault(fid, recent.fault)
                    elif (
                        not self.state.is_file_blocked(fid)
                        and self.state.get_hash_for_file_id(fid) is None
                    ):
                        await self._link_file_id(recent.request_id, recent.sha256, fid)

        pending_list = self.state.pop_pending_uploads(flow.id)
        if not pending_list or flow.response is None:
            return
        if flow.response.status_code >= 400:
            return

        presigned_key = flow.metadata.get("proxy_presigned_upload")
        if (
            isinstance(presigned_key, tuple)
            and len(presigned_key) == 2
            and flow.request.query.get("comp") != "block"
        ):
            self.state.pop_presigned_upload(str(presigned_key[0]), str(presigned_key[1]))

        extracted_ids: list[str] = []
        adapter = self.registry.match(flow)
        if adapter is not None:
            extracted_ids = adapter.extract_upload_file_ids(flow)
        else:
            extracted_ids = ChatGPTAdapter().extract_upload_file_ids(flow)

        for pending in pending_list:
            self.state.record_recent_cleared_upload(pending.client_ip, pending.site, pending)
            file_ids: list[str] = []
            if pending.file_id:
                file_ids.append(pending.file_id)
            for fid in extracted_ids:
                if fid not in file_ids:
                    file_ids.append(fid)

            if pending.fault is not None:
                if pending.sha256:
                    self.state.record_hash_fault(pending.sha256, pending.fault)
                for fid in file_ids:
                    self.state.record_file_fault(fid, pending.fault)
                if not file_ids:
                    self.state.record_unlinked_name_fault(
                        pending.client_ip,
                        pending.site,
                        pending.fault,
                    )
            else:
                for fid in file_ids:
                    await self._link_file_id(pending.request_id, pending.sha256, fid)

    async def _defer_blocked_upload(
        self,
        *,
        flow: http.HTTPFlow,
        client_ip: str,
        host: str,
        site: str,
        block_info: Any,
        file_name: str | None = None,
        mime: str | None = None,
        file_id: str | None = None,
    ) -> None:
        """Accept an upload from a blocked user and defer the synthetic reply to prompt send."""
        req_id = new_request_id()
        block_reason = extract_block_reason(block_info)
        event_reason = f"user_blocked: {block_reason}" if block_reason else "user_blocked"
        raw_bytes = flow.request.raw_content or b""
        resolved_name = file_name or flow.request.headers.get("x-file-name") or "upload.bin"
        resolved_mime = mime or flow.request.headers.get("content-type") or "application/octet-stream"
        fault = FileFault(
            file_name=resolved_name,
            mime=resolved_mime,
            size=len(raw_bytes),
            file_id=file_id,
            request_id=req_id,
            verdict="BLOCK",
            reason=event_reason,
            score=1.0,
            trust=0.3,
            mode="ENFORCE",
            scanned=False,
            blocked_user=True,
        )
        if file_id:
            self.state.record_file_fault(file_id, fault)
        self.state.add_pending_upload(
            flow.id,
            PendingUpload(
                request_id=req_id,
                sha256="",
                site=site,
                client_ip=client_ip,
                host=host,
                file_id=file_id,
                fault=fault,
            ),
        )
        await self._emit_event(
            ProxyEvent(
                request_id=req_id,
                client_ip=client_ip,
                host=host,
                site=site,
                kind="file",
                verdict="BLOCK",
                action="forward",
                reason=event_reason,
            )
        )

    async def _defer_unscanned_upload(
        self,
        *,
        flow: http.HTTPFlow,
        client_ip: str,
        host: str,
        site: str,
        reason: str,
        size: int,
        file_name: str | None = None,
        mime: str | None = None,
        file_id: str | None = None,
        request_id: str | None = None,
    ) -> None:
        """Accept an unscannable/oversized upload and record its fault for prompt enforcement."""
        req_id = request_id or new_request_id()
        resolved_name = file_name or flow.request.headers.get("x-file-name") or "upload.bin"
        resolved_mime = clean_mime_type(mime or flow.request.headers.get("content-type"))
        fault = FileFault(
            file_name=resolved_name,
            mime=resolved_mime,
            size=size,
            file_id=file_id,
            request_id=req_id,
            verdict="BLOCK",
            reason=reason,
            score=1.0,
            trust=0.3,
            mode="ENFORCE",
            scanned=False,
        )
        if file_id:
            self.state.record_file_fault(file_id, fault)
        self.state.add_pending_upload(
            flow.id,
            PendingUpload(
                request_id=req_id,
                sha256="",
                site=site,
                client_ip=client_ip,
                host=host,
                file_id=file_id,
                fault=fault,
            ),
        )
        await self._emit_event(
            ProxyEvent(
                request_id=req_id,
                client_ip=client_ip,
                host=host,
                site=site,
                kind="file",
                verdict="BLOCK",
                action="forward",
                reason=reason,
            )
        )

    async def _upload_gateway_failure(
        self,
        *,
        flow: http.HTTPFlow | None,
        adapter: SiteAdapter | None,
        item: ParsedRequest,
        client_ip: str,
        host: str,
        site: str,
        reason: str,
        presigned_file_id: str | None,
    ) -> PendingUpload | None:
        """Apply upload fail policy. Closed answers 4xx and does not forward the bytes."""
        meta = item.scan_request.file
        sha256 = meta.sha256 if meta is not None else ""
        file_name = meta.name if meta is not None else "upload.bin"
        mime = meta.mime if meta is not None else "application/octet-stream"
        size = meta.size if meta is not None else len(item.raw_bytes or b"")
        req_id = item.scan_request.request_id

        if self.config.fail_policy_uploads == "closed" and flow is not None:
            await self._apply_fail_policy(
                flow=flow,
                adapter=adapter,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=True,
                reason=reason,
                request_id=req_id,
            )
            return None

        fault = FileFault(
            file_name=file_name,
            mime=mime,
            size=size,
            sha256=sha256,
            file_id=presigned_file_id,
            request_id=req_id,
            verdict="BLOCK",
            reason=reason,
            score=1.0,
            trust=0.3,
            mode="ENFORCE",
            scanned=False,
        )
        await self._emit_event(
            ProxyEvent(
                request_id=req_id,
                client_ip=client_ip,
                host=host,
                site=site,
                kind="file",
                verdict="BLOCK",
                action="forward",
                reason=reason,
            )
        )
        if sha256:
            self.state.record_hash_fault(sha256, fault)
        if presigned_file_id:
            self.state.record_file_fault(presigned_file_id, fault)
        return PendingUpload(
            request_id=req_id,
            sha256=sha256,
            site=site,
            client_ip=client_ip,
            host=host,
            file_id=presigned_file_id,
            fault=fault,
        )

    async def _scan_upload_item(
        self,
        *,
        item: ParsedRequest,
        client_ip: str,
        host: str,
        site: str,
        presigned_file_id: str | None = None,
        flow: http.HTTPFlow | None = None,
        adapter: SiteAdapter | None = None,
    ) -> PendingUpload | None:
        """Scan an uploaded file via /scan/file.

        Returns None when fail-closed policy already answered the flow.
        A policy BLOCK verdict is recorded and the upload is still forwarded so
        the site can issue a file id; the prompt that references it is blocked.
        Gateway down, not ready, and timeout follow fail_policy_uploads (closed
        by default) and are not forwarded.
        """
        meta = item.scan_request.file
        sha256 = meta.sha256 if meta is not None else ""
        req_id = item.scan_request.request_id

        fault: FileFault | None = None
        try:
            resp = await self.gateway.scan_file(item.scan_request, item.raw_bytes or b"")
            flow.metadata["pi_last_scan"] = {
                "request_id": resp.request_id,
                "verdict": resp.verdict,
                "reason": resp.reason,
                "action": resp.action,
            }
            await self._flush_spool_if_needed()
            if resp.action not in ("forward", "warn_forward"):
                fault = FileFault.from_scan_response(item, resp, file_id=presigned_file_id)
        except GatewayNotReadyError as exc:
            reason = f"unscanned: gateway_not_ready ({exc})"
            flow.metadata["pi_scan_error"] = reason
            return await self._upload_gateway_failure(
                flow=flow,
                adapter=adapter,
                item=item,
                client_ip=client_ip,
                host=host,
                site=site,
                reason=reason,
                presigned_file_id=presigned_file_id,
            )
        except GatewayUnreachableError as exc:
            reason = f"unscanned: gateway_unreachable ({exc})"
            flow.metadata["pi_scan_error"] = reason
            return await self._upload_gateway_failure(
                flow=flow,
                adapter=adapter,
                item=item,
                client_ip=client_ip,
                host=host,
                site=site,
                reason=reason,
                presigned_file_id=presigned_file_id,
            )
        except GatewayError as exc:
            reason = f"unscanned: gateway_error ({exc})"
            flow.metadata["pi_scan_error"] = reason
            return await self._upload_gateway_failure(
                flow=flow,
                adapter=adapter,
                item=item,
                client_ip=client_ip,
                host=host,
                site=site,
                reason=reason,
                presigned_file_id=presigned_file_id,
            )

        if fault is not None:
            if sha256:
                self.state.record_hash_fault(sha256, fault)
            if presigned_file_id:
                self.state.record_file_fault(presigned_file_id, fault)
            self.state.record_unlinked_name_fault(client_ip, site, fault)

        return PendingUpload(
            request_id=req_id,
            sha256=sha256,
            site=site,
            client_ip=client_ip,
            host=host,
            file_id=presigned_file_id,
            fault=fault,
        )

    def _collect_prompt_file_faults(
        self,
        item: ParsedRequest,
        client_ip: str,
        site: str,
    ) -> list[tuple[str, FileFault]]:
        """Gather any recorded FileFaults referenced by a prompt's file_ids or attachment names."""
        prompt = item.scan_request.prompt
        if prompt is None:
            return []
        faults: list[tuple[str, FileFault]] = []
        seen_keys: set[str] = set()
        for fid in prompt.file_ids:
            fault = self.state.get_file_fault(fid)
            if fault is not None:
                key = fid or fault.sha256 or fault.file_name
                if key not in seen_keys:
                    seen_keys.add(key)
                    faults.append((fid, fault))
        for hist in prompt.history:
            if hist.role == "attachment" and hist.text.startswith("[") and "]\n" in hist.text:
                fname = hist.text[1 : hist.text.index("]\n")]
                fault = self.state.get_unlinked_name_fault(client_ip, site, fname)
                if fault is not None:
                    key = fault.file_id or fault.sha256 or fname
                    if key not in seen_keys:
                        seen_keys.add(key)
                        faults.append((fault.file_id or fname, fault))
        return faults

    async def _scan_prompt_item(
        self,
        *,
        flow: http.HTTPFlow,
        adapter: SiteAdapter,
        item: ParsedRequest,
        file_faults: list[tuple[str, FileFault]],
        client_ip: str,
        host: str,
        site: str,
    ) -> ScanResponse | None:
        try:
            resp = await self.gateway.scan_prompt(item.scan_request)
            flow.metadata["pi_last_scan"] = {
                "request_id": resp.request_id,
                "verdict": resp.verdict,
                "reason": resp.reason,
                "action": resp.action,
            }
            await self._flush_spool_if_needed()
            return resp
        except GatewayNotReadyError as exc:
            reason = f"unscanned: gateway_not_ready ({exc})"
        except GatewayUnreachableError as exc:
            reason = f"unscanned: gateway_unreachable ({exc})"
        except GatewayError as exc:
            reason = f"unscanned: gateway_error ({exc})"

        flow.metadata["pi_scan_error"] = reason

        enforce_faults = [pair for pair in file_faults if pair[1].mode == "ENFORCE"]
        if enforce_faults:
            directive = build_prompt_fault_directive(
                file_faults=enforce_faults,
                prompt_resp=None,
                model=item.model,
                conversation_id=item.conversation_id,
            )
            await self._deliver_prompt_synthetic_reply(
                flow=flow,
                adapter=adapter,
                item=item,
                directive=directive,
                request_id=item.scan_request.request_id,
                client_ip=client_ip,
                host=host,
                site=site,
            )
            return None

        await self._apply_fail_policy(
            flow=flow,
            adapter=adapter,
            client_ip=client_ip,
            host=host,
            site=site,
            is_upload=False,
            reason=reason,
            request_id=item.scan_request.request_id,
        )
        return None

    async def _deliver_prompt_synthetic_reply(
        self,
        *,
        flow: http.HTTPFlow,
        adapter: SiteAdapter,
        item: ParsedRequest,
        directive: VerdictDirective,
        request_id: str,
        client_ip: str,
        host: str,
        site: str,
    ) -> None:
        """Build and attach a synthetic reply (or 403 fallback) to a blocked prompt flow."""
        synthetic: http.Response | None = None
        try:
            synthetic = adapter.reply(directive, flow)
        except Exception as exc:
            logger.warning("Adapter %s failed building synthetic reply: %s", adapter.site, exc)
            synthetic = None

        if synthetic is None:
            flow.response = _plain_403(directive.render_text())
            await self._emit_event(
                ProxyEvent(
                    request_id=request_id,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                    kind="prompt",
                    verdict="BLOCK",
                    action="403",
                    reason=f"403 fallback: no template ({directive.reason})",
                )
            )
            return

        issued = list(flow.metadata.get("proxy_fake_ids", []))
        if item.user_message_id:
            issued.append(item.user_message_id)
        self.state.record_fake_ids(
            client_ip=client_ip,
            site=site,
            fake_ids=issued,
            prior_parent_id=item.parent_message_id,
        )
        flow.response = synthetic

    async def _enforce_prompt_verdict(
        self,
        *,
        flow: http.HTTPFlow,
        adapter: SiteAdapter,
        item: ParsedRequest,
        resp: ScanResponse,
        file_faults: list[tuple[str, FileFault]],
        client_ip: str,
        host: str,
        site: str,
    ) -> bool:
        """Apply prompt ScanResponse.action plus any deferred FileFaults."""
        if resp.action in ("forward", "warn_forward"):
            if resp.mode == "ENFORCE" and file_faults:
                directive = build_prompt_fault_directive(
                    file_faults=file_faults,
                    prompt_resp=None,
                    model=item.model,
                    conversation_id=item.conversation_id,
                )
                await self._deliver_prompt_synthetic_reply(
                    flow=flow,
                    adapter=adapter,
                    item=item,
                    directive=directive,
                    request_id=resp.request_id,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                )
                return False
            return True

        effective_faults = list(file_faults)
        if not effective_faults and (
            "uncleared_file" in resp.tier0.rules
            or (resp.reason or "").startswith(("referenced file ", "prompt references uncleared file "))
        ):
            unlinked = self.state.get_unlinked_faults_for_client(client_ip, site)
            if unlinked:
                fids = (item.scan_request.prompt.file_ids if item.scan_request.prompt else None) or []
                for idx, fault in enumerate(unlinked):
                    fid = fids[idx] if idx < len(fids) else (fault.file_id or fault.file_name)
                    effective_faults.append((fid, fault))

        directive = build_prompt_fault_directive(
            file_faults=effective_faults,
            prompt_resp=resp,
            model=item.model,
            conversation_id=item.conversation_id,
        )

        if resp.action == "403" and not file_faults:
            flow.response = _plain_403(directive.render_text())
            return False

        if resp.action in ("synthetic_reply", "403"):
            await self._deliver_prompt_synthetic_reply(
                flow=flow,
                adapter=adapter,
                item=item,
                directive=directive,
                request_id=resp.request_id,
                client_ip=client_ip,
                host=host,
                site=site,
            )
            return False

        flow.response = _plain_403(directive.render_text())
        return False

    async def _handle_blocked_user(
        self,
        flow: http.HTTPFlow,
        adapter: SiteAdapter | None,
        client_ip: str,
        host: str,
        site: str,
        block_info: Any,
    ) -> None:
        path = request_path(flow).lower()
        is_upload = _looks_like_upload(flow, adapter)
        kind = "file" if is_upload else "prompt"
        req_id = new_request_id()
        block_reason = extract_block_reason(block_info)
        event_reason = f"user_blocked: {block_reason}" if block_reason else "user_blocked"

        if _is_telemetry_path(path):
            flow.response = _plain_403(BLOCKED_USER_TEXT)
            self._attach_cors_headers(flow)
            return

        directive = VerdictDirective(
            verdict="BLOCK",
            action="synthetic_reply",
            reason="user_blocked",
            details=block_reason,
            blocked_user=True,
            client_ip=client_ip,
            host=host,
        )

        # Record user_message_id / parent_message_id if parsable so later unblocking stays clean
        parsed_user_msg_id: str | None = None
        parsed_parent_id: str | None = None
        skip_synthetic = False
        if adapter is not None and not is_upload:
            try:
                items = adapter.parse(flow)
                if items:
                    parsed_user_msg_id = items[0].user_message_id
                    parsed_parent_id = items[0].parent_message_id
                    directive.model = items[0].model
                    directive.conversation_id = items[0].conversation_id
                elif adapter.site == "gemini" and "batchexecute" in path:
                    skip_synthetic = True
            except Exception:
                pass

        response: http.Response | None = None
        if adapter is not None and not skip_synthetic:
            try:
                response = (
                    adapter.upload_error(directive, flow)
                    if is_upload
                    else adapter.reply(directive, flow)
                )
            except Exception:
                response = None

        if response is not None:
            action = "synthetic_reply"
            if not is_upload:
                issued = list(flow.metadata.get("proxy_fake_ids", []))
                if parsed_user_msg_id:
                    issued.append(parsed_user_msg_id)
                self.state.record_fake_ids(
                    client_ip=client_ip,
                    site=site,
                    fake_ids=issued,
                    prior_parent_id=parsed_parent_id,
                )
            flow.response = response
        else:
            action = "403"
            flow.response = _plain_403(directive.render_text() if not skip_synthetic else BLOCKED_USER_TEXT)

        self._attach_cors_headers(flow)

        if skip_synthetic:
            return

        await self._emit_event(
            ProxyEvent(
                request_id=req_id,
                client_ip=client_ip,
                host=host,
                site=site,
                kind=kind,
                verdict="BLOCK",
                action=action,  # type: ignore[arg-type]
                reason=event_reason,
            )
        )

    async def _apply_fail_policy(
        self,
        flow: http.HTTPFlow,
        adapter: SiteAdapter | None,
        client_ip: str,
        host: str,
        site: str,
        is_upload: bool,
        reason: str,
        request_id: str | None = None,
    ) -> None:
        kind = "file" if is_upload else "prompt"
        policy = self.config.fail_policy_uploads if is_upload else self.config.fail_policy_prompts
        req_id = request_id or new_request_id()

        if policy == "closed":
            directive = VerdictDirective(
                verdict="BLOCK",
                action="403",
                reason=reason,
            )
            resp: http.Response | None = None
            if is_upload and adapter is not None:
                try:
                    resp = adapter.upload_error(directive, flow)
                except Exception:
                    resp = None
            if resp is None:
                resp = _plain_403(format_flagged_reply(reason))
            flow.response = resp
            await self._emit_event(
                ProxyEvent(
                    request_id=req_id,
                    client_ip=client_ip,
                    host=host,
                    site=site,
                    kind=kind,
                    verdict="BLOCK",
                    action="403",
                    reason=reason,
                )
            )
            return

        # Fail-open: forward untouched and record unscanned event
        await self._emit_event(
            ProxyEvent(
                request_id=req_id,
                client_ip=client_ip,
                host=host,
                site=site,
                kind=kind,
                verdict="ALLOW",
                action="forward",
                reason=reason,
            )
        )


addons = [PromptInjectionAddon()]
