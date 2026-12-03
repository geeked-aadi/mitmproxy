"""mitmproxy edge addon for Prompt Injection Gateway (Agent A)."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

# Ensure monorepo root is importable when launched via `mitmdump -s proxy/addon.py`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from mitmproxy import http, tls  # noqa: E402

from proxy.adapters.base import SiteAdapter, get_client_ip, make_json_response, request_path  # noqa: E402
from proxy.adapters.registry import AdapterRegistry  # noqa: E402
from proxy.blocklist import BlockListProtocol, build_blocklist_client, extract_block_reason  # noqa: E402
from proxy.config import ProxyConfig, infer_site_for_host  # noqa: E402
from proxy.gateway_client import GatewayClient, GatewayError, GatewayUnreachableError  # noqa: E402
from proxy.models import (  # noqa: E402
    BLOCKED_USER_TEXT,
    ParsedRequest,
    ProxyEvent,
    ScanResponse,
    VerdictDirective,
    format_flagged_reply,
    new_request_id,
)
from proxy.state import ConversationState, PendingUpload  # noqa: E402

logger = logging.getLogger("proxy.addon")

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
    if method == "PUT":
        return True
    ct = flow.request.headers.get("content-type", "").lower()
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

    if method in ("POST", "PUT", "PATCH"):
        return True

    path = request_path(flow).lower()
    if any(path.endswith(ext) for ext in _STATIC_EXTENSIONS):
        return False

    # Ignore routine page/metadata GETs unless carrying body or interactive query/upload hints
    if flow.request.raw_content:
        return True
    if _looks_like_upload(flow, None):
        return True
    return any(hint in path for hint in ("generate", "completion", "conversation", "chat/"))


class PromptInjectionAddon:
    """mitmproxy addon enforcing gateway inspection on allowlisted LLM hosts."""

    def __init__(
        self,
        config: ProxyConfig | None = None,
        gateway: GatewayClient | None = None,
        registry: AdapterRegistry | None = None,
        state: ConversationState | None = None,
        blocklist: BlockListProtocol | None = None,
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

    def _get_blocklist(self) -> BlockListProtocol:
        if self._blocklist is None:
            self._blocklist = build_blocklist_client(
                url=self.config.supabase_url,
                key=self.config.supabase_key,
                users_yaml=self.config.users_yaml_path,
            )
        return self._blocklist

    def running(self) -> None:
        """Start blocklist client when mitmdump starts."""
        self._get_blocklist()

    async def done(self) -> None:
        """Close gateway HTTP client on shutdown."""
        await self.gateway.aclose()

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Restrict local CA TLS interception strictly to allowlisted hosts."""
        sni = data.client_hello.sni
        if sni is not None and not self.config.is_host_allowed(sni):
            data.ignore_connection = True

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        """Ensure full request buffering on allowlisted hosts and detect oversized bodies early."""
        host = flow.request.pretty_host
        if not self.config.is_host_allowed(host):
            return
        flow.request.stream = False
        cl_raw = flow.request.headers.get("content-length")
        if cl_raw is not None:
            try:
                if int(cl_raw) > self.config.max_body_bytes:
                    flow.metadata["proxy_oversized"] = True
                    if _looks_like_upload(flow, self.registry.match(flow)) and self.config.fail_policy_uploads == "closed":
                        flow.response = _plain_403("Request body exceeds maximum allowed size")
                    elif not _looks_like_upload(flow, self.registry.match(flow)) and self.config.fail_policy_prompts == "closed":
                        flow.response = _plain_403("Request body exceeds maximum allowed size")
            except ValueError:
                pass

    async def request(self, flow: http.HTTPFlow) -> None:
        """Inspect allowlisted upload/conversation requests via the gateway and enforce verdicts."""
        if flow.response is not None:
            return

        host = flow.request.pretty_host.lower()
        if not self.config.is_host_allowed(host):
            return

        site = self.config.site_for_host(host) or infer_site_for_host(host)
        client_ip = get_client_ip(flow)
        adapter = self.registry.match(flow)

        # 1. Blocked-user check before scanning
        block_info = self._get_blocklist().is_blocked(client_ip)
        if block_info is not None:
            await self._handle_blocked_user(flow, adapter, client_ip, host, site, block_info)
            return

        # 2. Oversized body check
        raw_len = len(flow.request.raw_content or b"")
        if flow.metadata.get("proxy_oversized") or raw_len > self.config.max_body_bytes:
            is_upload = _looks_like_upload(flow, adapter)
            await self._apply_fail_policy(
                flow=flow,
                adapter=adapter,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=is_upload,
                reason=f"unscanned: body size {raw_len} exceeds limit {self.config.max_body_bytes}",
            )
            return

        # 3. Unmatched request to an allowlisted host
        if adapter is None:
            if not _is_actionable_unrecognised(flow):
                return
            is_upload = _looks_like_upload(flow, None)
            await self._apply_fail_policy(
                flow=flow,
                adapter=None,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=is_upload,
                reason=f"unscanned: unrecognised request {flow.request.method} {request_path(flow)}",
            )
            return

        # 4. Strip fake message IDs issued by earlier synthetic replies before parsing/forwarding
        fake_ids = self.state.get_fake_ids(client_ip, site)
        if fake_ids:
            adapter.rewrite_request(flow, fake_ids, self.state)

        # 5. Parse flow into ScanRequest items
        try:
            parsed_items = adapter.parse(flow)
        except Exception as exc:
            is_upload = _looks_like_upload(flow, adapter)
            await self._apply_fail_policy(
                flow=flow,
                adapter=adapter,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=is_upload,
                reason=f"unscanned: parse error ({exc})",
            )
            return

        if not parsed_items:
            is_upload = _looks_like_upload(flow, adapter)
            await self._apply_fail_policy(
                flow=flow,
                adapter=adapter,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=is_upload,
                reason="unscanned: adapter returned no scannable items",
            )
            return

        # 6. Scan each item via the gateway
        pending_uploads: list[PendingUpload] = []
        for item in parsed_items:
            verdict_resp = await self._scan_item(
                flow=flow,
                adapter=adapter,
                item=item,
                client_ip=client_ip,
                host=host,
                site=site,
            )
            if verdict_resp is None:
                # Fail policy was already applied (either blocked response set or fail-open)
                return

            handled = await self._enforce_verdict(
                flow=flow,
                adapter=adapter,
                item=item,
                resp=verdict_resp,
                client_ip=client_ip,
                host=host,
                site=site,
            )
            if not handled:
                # Request was blocked with synthetic_reply / upload_error / 403
                return

            if item.scan_request.kind == "file" and item.scan_request.file is not None:
                pending_uploads.append(
                    PendingUpload(
                        request_id=item.scan_request.request_id,
                        sha256=item.scan_request.file.sha256,
                        site=site,
                        client_ip=client_ip,
                        host=host,
                    )
                )

        if pending_uploads:
            self.state.add_pending_upload(flow.id, pending_uploads[0])

    async def response(self, flow: http.HTTPFlow) -> None:
        """Link site-assigned file_ids after a cleared upload succeeds upstream."""
        pending = self.state.pop_pending_upload(flow.id)
        if pending is None or flow.response is None:
            return
        if flow.response.status_code >= 400:
            return

        adapter = self.registry.match(flow)
        if adapter is None:
            return

        file_ids = adapter.extract_upload_file_ids(flow)
        for file_id in file_ids:
            self.state.record_file_link(pending.sha256, file_id)
            try:
                await self.gateway.link_file(pending.request_id, pending.sha256, file_id)
            except GatewayError as exc:
                logger.warning("Failed to POST /files/link for %s: %s", file_id, exc)

    async def _scan_item(
        self,
        flow: http.HTTPFlow,
        adapter: SiteAdapter,
        item: ParsedRequest,
        client_ip: str,
        host: str,
        site: str,
    ) -> ScanResponse | None:
        is_upload = item.scan_request.kind == "file"
        try:
            if is_upload:
                return await self.gateway.scan_file(item.scan_request, item.raw_bytes or b"")
            return await self.gateway.scan_prompt(item.scan_request)
        except GatewayUnreachableError as exc:
            await self._apply_fail_policy(
                flow=flow,
                adapter=adapter,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=is_upload,
                reason=f"unscanned: gateway_unreachable ({exc})",
                request_id=item.scan_request.request_id,
            )
            return None
        except GatewayError as exc:
            await self._apply_fail_policy(
                flow=flow,
                adapter=adapter,
                client_ip=client_ip,
                host=host,
                site=site,
                is_upload=is_upload,
                reason=f"unscanned: gateway_error ({exc})",
                request_id=item.scan_request.request_id,
            )
            return None

    async def _enforce_verdict(
        self,
        flow: http.HTTPFlow,
        adapter: SiteAdapter,
        item: ParsedRequest,
        resp: ScanResponse,
        client_ip: str,
        host: str,
        site: str,
    ) -> bool:
        """Apply ScanResponse.action; return True if request should proceed upstream."""
        if resp.action in ("forward", "warn_forward"):
            return True

        directive = VerdictDirective(
            verdict=resp.verdict,
            action=resp.action,
            reason=resp.reason,
            model=item.model,
            conversation_id=item.conversation_id,
        )
        kind = item.scan_request.kind

        if resp.action == "403":
            flow.response = _plain_403(format_flagged_reply(resp.reason))
            return False

        if resp.action == "synthetic_reply":
            synthetic: http.Response | None = None
            try:
                if kind == "file":
                    synthetic = adapter.upload_error(directive, flow)
                else:
                    synthetic = adapter.reply(directive, flow)
            except Exception as exc:
                logger.warning("Adapter %s failed building synthetic reply: %s", adapter.site, exc)
                synthetic = None

            if synthetic is None:
                # 403 fallback when no template exists for the site/format
                flow.response = _plain_403(format_flagged_reply(resp.reason))
                await self.gateway.post_event(
                    ProxyEvent(
                        request_id=resp.request_id,
                        client_ip=client_ip,
                        host=host,
                        site=site,
                        kind=kind,
                        verdict="BLOCK",
                        action="403",
                        reason=f"403 fallback: no template ({resp.reason})",
                    )
                )
                return False

            if kind == "prompt":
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
            return False

        # Unknown action fallback -> fail-closed 403
        flow.response = _plain_403(format_flagged_reply(resp.reason))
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
        is_upload = _looks_like_upload(flow, adapter)
        kind = "file" if is_upload else "prompt"
        req_id = new_request_id()
        block_reason = extract_block_reason(block_info)
        event_reason = f"user_blocked: {block_reason}" if block_reason else "user_blocked"

        directive = VerdictDirective(
            verdict="BLOCK",
            action="synthetic_reply",
            reason="user_blocked",
            blocked_user=True,
        )

        # Record user_message_id / parent_message_id if parsable so later unblocking stays clean
        parsed_user_msg_id: str | None = None
        parsed_parent_id: str | None = None
        if adapter is not None and not is_upload:
            try:
                items = adapter.parse(flow)
                if items:
                    parsed_user_msg_id = items[0].user_message_id
                    parsed_parent_id = items[0].parent_message_id
                    directive.model = items[0].model
                    directive.conversation_id = items[0].conversation_id
            except Exception:
                pass

        response: http.Response | None = None
        if adapter is not None:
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
            flow.response = _plain_403(BLOCKED_USER_TEXT)

        await self.gateway.post_event(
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
            await self.gateway.post_event(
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
        await self.gateway.post_event(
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
