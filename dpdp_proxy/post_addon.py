"""DPDP Post-Addon: runs AFTER PromptInjectionAddon to record correlated post-PI outcomes."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mitmproxy import http  # noqa: E402

from proxy.adapters.base import get_client_ip  # noqa: E402
from proxy.adapters.registry import AdapterRegistry  # noqa: E402
from proxy.config import ProxyConfig, infer_site_for_host  # noqa: E402
from proxy.models import VerdictDirective  # noqa: E402

from dpdp_proxy.client import DPDPGatewayClient  # noqa: E402
from dpdp_proxy.state import DPDPProxyState, SHARED_DPDP_STATE  # noqa: E402

logger = logging.getLogger("dpdp_proxy.post")


def _plain_403_response(message: str) -> http.Response:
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


class DPDPPostAddon:
    """mitmproxy addon running after PromptInjectionAddon to correlate DPDP + PI outcomes."""

    def __init__(
        self,
        *,
        config: ProxyConfig | None = None,
        dpdp_client: DPDPGatewayClient | None = None,
        registry: AdapterRegistry | None = None,
        state: DPDPProxyState | None = None,
        pi_state: Any | None = None,
    ) -> None:
        self.config = config or ProxyConfig.from_env()
        self.dpdp_client = dpdp_client or DPDPGatewayClient()
        self.registry = registry or AdapterRegistry()
        self.state = state or SHARED_DPDP_STATE
        self._pi_state = pi_state

    async def done(self) -> None:
        await self.dpdp_client.aclose()

    async def request(self, flow: http.HTTPFlow) -> None:
        masked_meta = flow.metadata.get("dpdp_confirmed_masked")
        pi_scan = flow.metadata.get("pi_last_scan") or {}
        pi_req_id = pi_scan.get("request_id")
        pi_verdict = pi_scan.get("verdict")
        pi_reason = pi_scan.get("reason")

        if isinstance(masked_meta, dict):
            has_pi_scan = isinstance(pi_scan, dict) and bool(pi_req_id) and bool(pi_verdict)
            if flow.response is None and not has_pi_scan:
                err_msg = (
                    "**Security Gateway Verification Required — Request Withheld**\n\n"
                    "Your DPDP-masked request was withheld locally and **not** forwarded to the AI provider "
                    "because it did not complete Prompt Injection Security Gateway inspection."
                )
                adapter = self.registry.match(flow)
                resp: http.Response | None = None
                if adapter is not None:
                    try:
                        directive = VerdictDirective(
                            verdict="BLOCK",
                            action="synthetic_reply",
                            reason="Prompt Injection Security Gateway did not inspect masked request",
                            model=masked_meta.get("model"),
                            conversation_id=masked_meta.get("conversation_id"),
                        )
                        resp = adapter.reply(directive, flow)
                        if resp is not None:
                            issued = list(flow.metadata.get("proxy_fake_ids", []))
                            self.state.record_fake_ids(
                                masked_meta["client_ip"],
                                masked_meta["site"],
                                issued,
                            )
                    except Exception:
                        resp = None
                flow.response = resp if resp is not None else _plain_403_response(err_msg)
                await self.dpdp_client.post_event(
                    {
                        "request_id": masked_meta["request_id"],
                        "parent_request_id": masked_meta.get("parent_request_id"),
                        "pi_request_id": pi_req_id,
                        "pi_verdict": pi_verdict,
                        "pi_reason": pi_reason or "Missing Prompt Injection scan on DPDP-confirmed request",
                        "client_ip": masked_meta["client_ip"],
                        "host": masked_meta["host"],
                        "site": masked_meta["site"],
                        "kind": masked_meta["kind"],
                        "file_name": masked_meta.get("file_name"),
                        "entity_counts": masked_meta.get("entity_counts") or {},
                        "findings": masked_meta.get("findings") or [],
                        "masked_text": masked_meta.get("masked_text"),
                        "synthetic_text": err_msg,
                        "reason": masked_meta.get("reason") or "Missing Prompt Injection verification",
                        "outcome": "ERROR",
                        "mask_mode": masked_meta.get("mask_mode") or "MASK",
                        "stage": "post_pi",
                    }
                )
                return

            blocked_by_pi = flow.response is not None or pi_verdict == "BLOCK" or pi_scan.get("action") in ("synthetic_reply", "403")
            outcome = "MASKED_BLOCKED_BY_PI" if blocked_by_pi else "MASKED_AND_SENT"
            await self.dpdp_client.post_event(
                {
                    "request_id": masked_meta["request_id"],
                    "parent_request_id": masked_meta.get("parent_request_id"),
                    "pi_request_id": pi_req_id,
                    "pi_verdict": pi_verdict,
                    "pi_reason": pi_reason,
                    "client_ip": masked_meta["client_ip"],
                    "host": masked_meta["host"],
                    "site": masked_meta["site"],
                    "kind": masked_meta["kind"],
                    "file_name": masked_meta.get("file_name"),
                    "entity_counts": masked_meta.get("entity_counts") or {},
                    "findings": masked_meta.get("findings") or [],
                    "masked_text": masked_meta.get("masked_text"),
                    "reason": masked_meta.get("reason") or "",
                    "outcome": outcome,
                    "mask_mode": masked_meta.get("mask_mode") or "MASK",
                    "stage": "post_pi",
                }
            )
            return

        clean_meta = flow.metadata.get("dpdp_clean_scan")
        if isinstance(clean_meta, dict):
            host = flow.request.pretty_host.lower()
            site = self.config.site_for_host(host) or infer_site_for_host(host)
            client_ip = get_client_ip(flow)
            kind = str(clean_meta.get("kind") or "prompt")
            scope = "attached file" if kind == "file" else "prompt"
            has_pi_scan = isinstance(pi_scan, dict) and bool(pi_req_id) and bool(pi_verdict)
            pi_scan_error = flow.metadata.get("pi_scan_error")

            if flow.response is None and not has_pi_scan:
                err_detail = str(pi_scan_error or pi_reason or "Prompt Injection Security Gateway did not inspect request")
                err_msg = (
                    "**Security Gateway Verification Required — Request Withheld**\n\n"
                    f"Your {scope} was withheld locally and **not** forwarded to the AI provider "
                    f"because Prompt Injection Security Gateway inspection did not complete ({err_detail})."
                )
                adapter = self.registry.match(flow)
                resp: http.Response | None = None
                if adapter is not None:
                    try:
                        directive = VerdictDirective(
                            verdict="BLOCK",
                            action="403" if kind == "file" else "synthetic_reply",
                            reason=err_detail,
                        )
                        resp = (
                            adapter.upload_error(directive, flow)
                            if kind == "file"
                            else adapter.reply(directive, flow)
                        )
                        if resp is not None and kind != "file":
                            issued = list(flow.metadata.get("proxy_fake_ids", []))
                            self.state.record_fake_ids(client_ip, site, issued)
                    except Exception:
                        resp = None
                flow.response = resp if resp is not None else _plain_403_response(err_msg)
                await self.dpdp_client.post_event(
                    {
                        "request_id": str(clean_meta["request_id"]),
                        "pi_request_id": pi_req_id,
                        "pi_verdict": None,
                        "pi_reason": err_detail,
                        "client_ip": client_ip,
                        "host": host,
                        "site": site,
                        "kind": kind,
                        "file_name": clean_meta.get("file_name"),
                        "entity_counts": {},
                        "findings": [],
                        "masked_text": None,
                        "synthetic_text": err_msg,
                        "reason": f"No PII detected in {scope}; withheld because Security Gateway did not inspect request ({err_detail}).",
                        "outcome": "ERROR",
                        "mask_mode": str(clean_meta.get("mask_mode") or "MASK"),
                        "stage": "post_pi",
                        "latency_ms": float(clean_meta.get("latency_ms") or 0.0),
                    }
                )
                return

            blocked_by_pi = flow.response is not None or pi_verdict == "BLOCK" or pi_scan.get("action") in ("synthetic_reply", "403")
            outcome = "CLEAN_BLOCKED_BY_PI" if blocked_by_pi else "CLEAN_ALLOWED"
            effective_pi_reason = pi_reason or (str(pi_scan_error) if pi_scan_error else None)
            reason = (
                f"No PII detected in {scope}; blocked downstream by Security Gateway ({effective_pi_reason})."
                if blocked_by_pi and effective_pi_reason
                else f"No PII detected in {scope} under DPDP Act policy."
            )
            await self.dpdp_client.post_event(
                {
                    "request_id": str(clean_meta["request_id"]),
                    "pi_request_id": pi_req_id,
                    "pi_verdict": pi_verdict or ("BLOCK" if blocked_by_pi else None),
                    "pi_reason": effective_pi_reason,
                    "client_ip": client_ip,
                    "host": host,
                    "site": site,
                    "kind": kind,
                    "file_name": clean_meta.get("file_name"),
                    "entity_counts": {},
                    "findings": [],
                    "masked_text": None,
                    "reason": reason,
                    "outcome": outcome,
                    "mask_mode": str(clean_meta.get("mask_mode") or "MASK"),
                    "stage": "post_pi",
                    "latency_ms": float(clean_meta.get("latency_ms") or 0.0),
                }
            )


addons = [DPDPPostAddon()]
