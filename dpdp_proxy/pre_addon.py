"""DPDP Pre-Addon: runs BEFORE PromptInjectionAddon to scan PII first, hold/ask 'yes'/'no' consent, and mask."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mitmproxy import ctx, http  # noqa: E402

from proxy.adapters.base import (  # noqa: E402
    get_client_ip,
    make_json_response,
    request_path,
    sha256_hex,
)
from proxy.adapters.chatgpt import ChatGPTAdapter  # noqa: E402
from proxy.adapters.kimi import _decode_connect_frames, _encode_connect_frame  # noqa: E402
from proxy.adapters.registry import AdapterRegistry  # noqa: E402
from proxy.body import decode_request_body, parse_json_body, parse_multipart_body  # noqa: E402
from proxy.config import ProxyConfig, infer_site_for_host  # noqa: E402
from proxy.models import VerdictDirective, clean_mime_type, new_request_id  # noqa: E402

from dpdp_proxy.client import DPDPGatewayClient, PIGatewayFileHelper  # noqa: E402
from dpdp_proxy.rewriter import (  # noqa: E402
    build_dpdp_cancelled_reply_text,
    build_dpdp_consent_reply_text,
    build_dpdp_reason_text,
    build_synthetic_upload_receipt,
    is_consent_no,
    is_consent_yes,
    rewrite_consent_yes_flow,
    upload_masked_file_upstream,
)
from dpdp_proxy.state import DPDPProxyState, HeldPrompt, HeldUpload, SHARED_DPDP_STATE  # noqa: E402

logger = logging.getLogger("dpdp_proxy.pre")

_CHATGPT_UPLOADED_RE = re.compile(r"^/backend-api/files/([^/]+)/uploaded/?$", re.IGNORECASE)
_CHATGPT_FILE_GET_RE = re.compile(r"^/backend-api/files/([^/]+)/?$", re.IGNORECASE)
_KIMI_HOSTS = frozenset({"kimi.moonshot.cn", "www.kimi.com", "kimi.com", "www.kimi.ai", "kimi.ai"})


def _plain_403(message: str) -> http.Response:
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


def _find_pi_addon() -> Any | None:
    """Locate the live PromptInjectionAddon via mitmproxy ctx.master.addons."""
    try:
        master = getattr(ctx, "master", None)
        addons_mgr = getattr(master, "addons", None)
        if addons_mgr is None:
            return None

        getter = getattr(addons_mgr, "get", None)
        if callable(getter):
            found = getter("promptinjectionaddon")
            if found is not None and type(found).__name__ == "PromptInjectionAddon":
                return found

        lookup = getattr(addons_mgr, "lookup", None)
        if isinstance(lookup, dict):
            for obj in lookup.values():
                if type(obj).__name__ == "PromptInjectionAddon":
                    return obj

        visited: set[int] = set()
        stack: list[Any] = list(getattr(addons_mgr, "chain", ()))
        while stack:
            cur = stack.pop(0)
            if cur is None or id(cur) in visited:
                continue
            visited.add(id(cur))
            if type(cur).__name__ == "PromptInjectionAddon":
                return cur
            ns = getattr(cur, "ns", None)
            if ns is not None:
                stack.append(ns)
            sub_addons = getattr(cur, "addons", None)
            if isinstance(sub_addons, (list, tuple, set)):
                stack.extend(sub_addons)
    except Exception:
        pass
    return None


def _parse_content_range(header: str) -> tuple[int, int, int | None] | None:
    m = re.match(r"^\s*bytes\s+(\d+)-(\d+)/(\d+|\*)\s*$", header or "", re.IGNORECASE)
    if not m:
        return None
    start = int(m.group(1))
    end = int(m.group(2))
    total = None if m.group(3) == "*" else int(m.group(3))
    return start, end, total


def _parse_azure_blocklist(raw: bytes) -> list[str]:
    import xml.etree.ElementTree as ET

    if not raw:
        return []
    try:
        root = ET.fromstring(raw.decode("utf-8", errors="replace"))
    except ET.ParseError:
        return []
    return [elem.text.strip() for elem in root if elem.text and elem.text.strip()]


def _extract_multipart_details(flow: http.HTTPFlow) -> tuple[str, list[tuple[str, str]]]:
    """Return (file_field_name, extra_non_file_fields) for multipart uploads."""
    ct = flow.request.headers.get("content-type", "")
    if "multipart/" not in ct.lower():
        return "file", []
    try:
        parts = parse_multipart_body(ct, decode_request_body(flow.request))
    except Exception:
        return "file", []
    file_field = "file"
    extra: list[tuple[str, str]] = []
    for part in parts:
        if part.filename is not None or part.field_name in ("file", "upload", "data", "document"):
            file_field = part.field_name or "file"
        elif part.field_name:
            extra.append((part.field_name, part.data.decode("utf-8", errors="replace")))
    return file_field, extra


def _summary_findings(entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        out.append(
            {
                "entity_type": str(ent.get("entity_type") or "PII"),
                "masked_preview": str(ent.get("masked_preview") or "[REDACTED]"),
                "start": int(ent.get("start") or 0),
                "end": int(ent.get("end") or 0),
                "confidence": float(ent.get("confidence") or 1.0),
                "source": str(ent.get("source") or "dpdp"),
                "line": ent.get("line"),
                "location": ent.get("location"),
            }
        )
    return out


class DPDPTextDirective(VerdictDirective):
    """VerdictDirective subclass that renders custom DPDP consent/status Markdown directly."""

    custom_text: str = ""

    def render_text(self) -> str:
        return self.custom_text or super().render_text()


class DPDPPreAddon:
    """mitmproxy addon running BEFORE PromptInjectionAddon: DPDP-first scan + consent + masking."""

    def __init__(
        self,
        *,
        config: ProxyConfig | None = None,
        dpdp_client: DPDPGatewayClient | None = None,
        pi_helper: PIGatewayFileHelper | None = None,
        registry: AdapterRegistry | None = None,
        state: DPDPProxyState | None = None,
        pi_state: Any | None = None,
        fail_policy: str | None = None,
    ) -> None:
        self.config = config or ProxyConfig.from_env()
        self.dpdp_client = dpdp_client or DPDPGatewayClient()
        self.pi_helper = pi_helper or PIGatewayFileHelper(
            base_url=self.config.gateway_url,
            token=self.config.gateway_token,
        )
        self.registry = registry or AdapterRegistry()
        self.state = state or SHARED_DPDP_STATE
        self._pi_state = pi_state
        self.fail_policy = (fail_policy or os.getenv("DPDP_FAIL_POLICY", "open")).strip().lower()

    def _get_pi_state(self) -> Any | None:
        if self._pi_state is not None:
            return self._pi_state
        addon = _find_pi_addon()
        return getattr(addon, "state", None) if addon is not None else None

    @staticmethod
    def _is_user_blocked_in_pi(client_ip: str) -> bool:
        addon = _find_pi_addon()
        if addon is None or not hasattr(addon, "_get_blocklist"):
            return False
        try:
            return addon._get_blocklist().is_blocked(client_ip) is not None
        except Exception:
            return False

    async def done(self) -> None:
        await self.dpdp_client.aclose()
        await self.pi_helper.aclose()

    def _cache_presign_or_scotty_headers(
        self,
        flow: http.HTTPFlow,
        client_ip: str,
        host: str,
        site: str,
        path: str,
    ) -> None:
        if ChatGPTAdapter.is_presigned_control(flow):
            try:
                body = parse_json_body(flow.request)
                if isinstance(body, dict) and ("file_name" in body or "file_size" in body):
                    self.state.record_presign_create(
                        client_ip,
                        site,
                        flow.request.pretty_url,
                        {k: v for k, v in flow.request.headers.items()},
                        body,
                    )
            except ValueError:
                pass
            return

        goog_cmd = flow.request.headers.get("x-goog-upload-command", "").lower()
        if "start" in goog_cmd and "finalize" not in goog_cmd:
            uid = flow.request.query.get("upload_id") or flow.request.query.get("uploadId") or ""
            chunk_path = f"{path}?upload_id={uid}" if uid else path
            self.state.record_scotty_start(
                client_ip,
                host,
                chunk_path,
                flow.request.pretty_url,
                {k: v for k, v in flow.request.headers.items()},
            )

    def _intercept_held_chatgpt_control(self, flow: http.HTTPFlow, host: str, path: str) -> bool:
        """Intercept ChatGPT /uploaded, /process_upload_stream, and GET /files/<id> for held uploads."""
        if host not in ("chatgpt.com", "chat.openai.com"):
            return False

        method = flow.request.method.upper()
        if method == "GET":
            m_get = _CHATGPT_FILE_GET_RE.match(path)
            if m_get and self.state.get_held_upload(m_get.group(1)) is not None:
                fid = m_get.group(1)
                flow.response = make_json_response({"id": fid, "status": "processed"})
                return True
            return False

        if method != "POST":
            return False

        m_up = _CHATGPT_UPLOADED_RE.match(path)
        if m_up:
            fid = m_up.group(1)
            held = self.state.get_held_upload(fid)
            if held is not None:
                held.finalize_url = flow.request.pretty_url
                held.finalize_headers = {k: v for k, v in flow.request.headers.items()}
                held.finalize_body = bytes(flow.request.raw_content or b"{}")
                flow.response = make_json_response({"status": "success", "file_id": fid})
                return True
            return False

        if path.rstrip("/").lower() == "/backend-api/files/process_upload_stream":
            try:
                body_dict = parse_json_body(flow.request)
            except ValueError:
                body_dict = {}
            fid = body_dict.get("file_id") if isinstance(body_dict, dict) else None
            if isinstance(fid, str) and self.state.get_held_upload(fid) is not None:
                held = self.state.get_held_upload(fid)
                assert held is not None
                held.finalize_url = flow.request.pretty_url
                held.finalize_headers = {k: v for k, v in flow.request.headers.items()}
                held.finalize_body = bytes(flow.request.raw_content or b"{}")
                flow.response = make_json_response({"status": "success", "file_id": fid})
                return True
        return False

    def _intercept_held_kimi_control(self, flow: http.HTTPFlow, host: str, path: str) -> bool:
        """Intercept Kimi GetFileParseProgress / GetFile polling for locally quarantined uploads."""
        if host not in _KIMI_HOSTS or flow.request.method.upper() != "POST":
            return False
        low_path = path.lower().rstrip("/")
        if not (
            low_path.endswith("/getfileparseprogress")
            or low_path.endswith("/fileservice/getfile")
        ):
            return False

        raw = decode_request_body(flow.request)
        frames = _decode_connect_frames(raw)
        if not frames:
            return False

        matched_held: list[HeldUpload] = []

        def _collect(node: Any) -> None:
            if isinstance(node, str):
                hu = self.state.get_held_upload(node)
                if hu is not None and hu not in matched_held:
                    matched_held.append(hu)
            elif isinstance(node, list):
                for item in node:
                    _collect(item)
            elif isinstance(node, dict):
                for v in node.values():
                    _collect(v)

        _collect(frames[0])
        if not matched_held:
            return False

        hu = matched_held[0]
        ct = flow.request.headers.get("content-type", "").lower()
        if "getfileparseprogress" in low_path:
            payload: dict[str, Any] = {
                "status": "FILE_PARSE_STATUS_SUCCESS",
                "progress": 100,
                "files": [
                    {
                        "id": h.temp_file_id,
                        "fileId": h.temp_file_id,
                        "name": h.file_name,
                        "status": "FILE_PARSE_STATUS_SUCCESS",
                        "progress": 100,
                    }
                    for h in matched_held
                ],
            }
        else:
            payload = {
                "file": {
                    "id": hu.temp_file_id,
                    "name": hu.file_name,
                    "status": "FILE_STATUS_PARSED",
                    "mimeType": hu.mime_type,
                    "size": len(hu.raw_bytes),
                }
            }

        if "connect+" in ct:
            body = _encode_connect_frame(payload) + _encode_connect_frame({}, flags=2)
            flow.response = http.Response.make(
                200,
                body,
                {
                    "Content-Type": "application/connect+json",
                    "Cache-Control": "no-store",
                    "Content-Length": str(len(body)),
                },
            )
        else:
            flow.response = make_json_response(payload)
        return True

    @staticmethod
    def _cors_headers(flow: http.HTTPFlow) -> dict[str, str]:
        origin = flow.request.headers.get("origin")
        if not origin:
            return {}
        return {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
        }

    def _intercept_held_deepseek_control(self, flow: http.HTTPFlow, host: str, path: str) -> bool:
        """Intercept DeepSeek /api/v0/file/{fetch_files,parse,delete} calls for locally held uploads."""
        if "deepseek" not in host or flow.request.method.upper() != "POST":
            return False
        low_path = path.lower().rstrip("/")
        if low_path not in (
            "/api/v0/file/fetch_files",
            "/api/v0/file/parse",
            "/api/v0/file/delete",
        ):
            return False
        try:
            body_dict = parse_json_body(flow.request)
        except ValueError:
            return False
        if not isinstance(body_dict, dict):
            return False

        matched: list[HeldUpload] = []
        raw_ids: list[str] = []
        if isinstance(body_dict.get("file_ids"), list):
            raw_ids.extend(str(x) for x in body_dict["file_ids"] if isinstance(x, str) and x)
        for key in ("file_id", "id"):
            val = body_dict.get(key)
            if isinstance(val, str) and val:
                raw_ids.append(val)
        for fid in raw_ids:
            hu = self.state.get_held_upload(fid)
            if hu is not None and hu not in matched:
                matched.append(hu)
        if not matched:
            return False

        extra = self._cors_headers(flow)
        if low_path.endswith("/delete"):
            for hu in matched:
                self.state.pop_held_upload(hu.temp_file_id)
            flow.response = make_json_response(
                {"code": 0, "msg": "", "data": None},
                extra_headers=extra,
            )
            return True

        if low_path.endswith("/parse"):
            hu = matched[0]
            flow.response = make_json_response(
                {
                    "code": 0,
                    "msg": "",
                    "data": {
                        "biz_data": {
                            "id": hu.temp_file_id,
                            "file_name": hu.file_name,
                            "status": "SUCCESS",
                        }
                    },
                },
                extra_headers=extra,
            )
            return True

        flow.response = make_json_response(
            {
                "code": 0,
                "msg": "",
                "data": {
                    "biz_data": {
                        "files": [
                            {
                                "id": hu.temp_file_id,
                                "file_name": hu.file_name,
                                "file_size": len(hu.raw_bytes),
                                "file_type": hu.mime_type,
                                "token_usage": max(1, len(hu.raw_bytes) // 4),
                                "status": "SUCCESS",
                                "error_code": None,
                                "error_msg": None,
                            }
                            for hu in matched
                        ]
                    }
                },
            },
            extra_headers=extra,
        )
        return True

    def _intercept_held_claude_control(self, flow: http.HTTPFlow, host: str, path: str) -> bool:
        """Intercept Claude file metadata/list/status/delete calls referencing locally held uploads."""
        if host != "claude.ai":
            return False
        method = flow.request.method.upper()
        if method not in ("GET", "POST", "DELETE"):
            return False
        low_path = path.lower()
        # Never intercept conversation completion/prompt endpoints or upload endpoints themselves.
        if (
            "/completion" in low_path
            or "/retry_completion" in low_path
            or "/append_message" in low_path
            or low_path.endswith("/upload")
            or low_path.endswith("/upload-file")
            or low_path.endswith("/upload_file")
            or low_path.endswith("/convert_document")
            or low_path.endswith("/files")
        ):
            return False
        if not any(seg in low_path for seg in ("/files", "/file", "/wiggle/", "dpdp-file-")):
            return False

        client_ip = get_client_ip(flow)
        client_held = self.state.get_held_uploads_for_client(client_ip, "claude")
        extra = self._cors_headers(flow)

        if "list-files" in low_path or "list_files" in low_path:
            if not client_held:
                return False
            files_meta = [
                {
                    "path": hu.virtual_path or f"/mnt/user-data/uploads/{hu.temp_file_id}/{hu.file_name}",
                    "file_name": hu.file_name,
                    "sanitized_name": hu.file_name,
                    "size_bytes": len(hu.raw_bytes),
                    "file_size": len(hu.raw_bytes),
                    "file_kind": "image" if hu.mime_type.startswith("image/") else "document",
                    "mime_type": hu.mime_type,
                    "file_uuid": hu.temp_file_id,
                    "uuid": hu.temp_file_id,
                    "id": hu.temp_file_id,
                }
                for hu in client_held
            ]
            flow.response = make_json_response(
                {
                    "success": True,
                    "files": [m["path"] for m in files_meta],
                    "files_meta": files_meta,
                },
                extra_headers=extra,
            )
            return True

        candidate_ids: list[str] = []
        for m in re.finditer(r"dpdp-file-[a-f0-9]+", path, re.IGNORECASE):
            candidate_ids.append(m.group(0))

        body_str = ""
        if flow.request.raw_content:
            try:
                body_str = decode_request_body(flow.request).decode("utf-8", errors="ignore")
                for m in re.finditer(r"dpdp-file-[a-f0-9]+", body_str, re.IGNORECASE):
                    candidate_ids.append(m.group(0))
            except Exception:
                pass

        matched: list[HeldUpload] = []
        for fid in candidate_ids:
            hu = self.state.get_held_upload(fid)
            if hu is not None and hu not in matched:
                matched.append(hu)

        haystack = f"{flow.request.path or path}\n{body_str}"
        for hu in client_held:
            if hu in matched:
                continue
            if (
                hu.temp_file_id in haystack
                or (hu.virtual_path and hu.virtual_path in haystack)
                or (hu.file_name and f"/uploads/{hu.file_name}" in haystack)
            ):
                matched.append(hu)

        if not matched:
            return False

        if method == "DELETE":
            for hu in matched:
                self.state.pop_held_upload(hu.temp_file_id)
            flow.response = make_json_response({"success": True}, extra_headers=extra)
            return True

        hu = matched[0]
        if method == "GET" and any(
            seg in low_path for seg in ("download-file", "download_file", "/download", "/content", "/preview", "/thumbnail")
        ):
            is_pdf = hu.mime_type == "application/pdf" or hu.file_name.lower().endswith(".pdf")
            if is_pdf:
                body_text = (hu.masked_preview or f"[DPDP Privacy Layer: pending consent for {hu.file_name}]")[:500]
                safe_text = body_text.encode("latin-1", "replace").decode("latin-1").replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
                stream_data = f"BT /F1 11 Tf 48 740 Td ({safe_text[:100]}) Tj ET".encode("latin-1")
                objs = [
                    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
                    b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
                    b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
                    b"4 0 obj\n<< /Length " + str(len(stream_data)).encode("ascii") + b" >>\nstream\n" + stream_data + b"\nendstream\nendobj\n",
                    b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
                ]
                pdf = bytearray(b"%PDF-1.4\n")
                offsets = []
                for obj in objs:
                    offsets.append(len(pdf))
                    pdf.extend(obj)
                xref_pos = len(pdf)
                pdf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
                for off in offsets:
                    pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
                pdf.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
                headers = {"Content-Type": "application/pdf", "Content-Length": str(len(pdf)), **extra}
                flow.response = http.Response.make(200, bytes(pdf), headers)
                return True
            preview_bytes = (hu.masked_preview or f"[DPDP Privacy Layer: pending consent for {hu.file_name}]").encode("utf-8")
            headers = {"Content-Type": "text/plain; charset=utf-8", "Content-Length": str(len(preview_bytes)), **extra}
            flow.response = http.Response.make(200, preview_bytes, headers)
            return True

        file_kind = "image" if hu.mime_type.startswith("image/") else "document"
        flow.response = make_json_response(
            {
                "file_uuid": hu.temp_file_id,
                "uuid": hu.temp_file_id,
                "id": hu.temp_file_id,
                "success": True,
                "status": "ready",
                "path": hu.virtual_path or f"/mnt/user-data/uploads/{hu.temp_file_id}/{hu.file_name}",
                "file_name": hu.file_name,
                "sanitized_name": hu.file_name,
                "file_size": len(hu.raw_bytes),
                "size_bytes": len(hu.raw_bytes),
                "file_kind": file_kind,
                "mime_type": hu.mime_type,
            },
            extra_headers=extra,
        )
        return True

    def _deliver_reply(
        self,
        flow: http.HTTPFlow,
        *,
        adapter: Any,
        item: Any,
        directive: DPDPTextDirective,
        client_ip: str,
        site: str,
    ) -> None:
        resp = adapter.reply(directive, flow)
        if resp is not None:
            issued = list(flow.metadata.get("proxy_fake_ids", []))
            if getattr(item, "user_message_id", None):
                issued.append(item.user_message_id)
            self.state.record_fake_ids(
                client_ip,
                site,
                issued,
                prior_parent_id=getattr(item, "parent_message_id", None),
            )
            flow.response = resp
        else:
            flow.response = _plain_403(directive.render_text())

    async def _scan_and_hold_upload(
        self,
        *,
        flow: http.HTTPFlow,
        req_id: str,
        client_ip: str,
        host: str,
        site: str,
        file_name: str,
        mime_type: str,
        raw_bytes: bytes,
        temp_fid: str,
        is_presigned: bool,
        mask_mode: str,
        multipart_field_name: str = "file",
        extra_form_fields: list[tuple[str, str]] | None = None,
        presign_create: tuple[str, dict[str, str], dict[str, Any]] | None = None,
        scotty: tuple[str, dict[str, str]] | None = None,
        virtual_path: str = "",
    ) -> bool:
        """Scan file bytes in dpdp_gateway first. Returns True if quarantined (flow.response set)."""
        clean_mime = clean_mime_type(mime_type)
        t0 = time.perf_counter()
        try:
            scan = await self.dpdp_client.scan_file(
                request_id=req_id,
                client_ip=client_ip,
                host=host,
                site=site,
                file_name=file_name,
                mime=clean_mime,
                raw_bytes=raw_bytes,
            )
        except Exception as exc:
            logger.warning("DPDP /dpdp/scan/file failed: %s", exc)
            if self.fail_policy == "closed":
                err_msg = (
                    "**DPDP Privacy Layer Unavailable — Upload Withheld**\n\n"
                    f"The attached file was withheld locally because the DPDP scanner could not inspect it ({exc})."
                )
                flow.response = _plain_403(err_msg)
                await self.dpdp_client.post_event(
                    {
                        "request_id": req_id,
                        "client_ip": client_ip,
                        "host": host,
                        "site": site,
                        "kind": "file",
                        "file_name": file_name,
                        "reason": f"DPDP upload scan failed ({exc})",
                        "outcome": "ERROR",
                        "mask_mode": mask_mode,
                        "stage": "dpdp_scan",
                        "synthetic_text": err_msg,
                    }
                )
                return True
            return False

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if not scan.get("has_pii"):
            flow.metadata["dpdp_clean_scan"] = {
                "request_id": req_id,
                "kind": "file",
                "file_name": file_name,
                "mask_mode": mask_mode,
                "latency_ms": latency_ms,
            }
            return False

        counts = dict(scan.get("entity_counts") or {})
        entities = [
            {**ent, "location": "attached file"}
            for ent in (scan.get("entities") or [])
            if isinstance(ent, dict)
        ]
        reason = str(scan.get("reason") or "").strip() or build_dpdp_reason_text(
            entity_counts=counts,
            has_prompt_pii=False,
            has_file_pii=True,
        )
        masked_preview = str(scan.get("masked_text") or "")

        held_up = HeldUpload(
            temp_file_id=temp_fid,
            site=site,
            host=host,
            client_ip=client_ip,
            file_name=file_name,
            mime_type=clean_mime,
            raw_bytes=raw_bytes,
            upload_url=flow.request.pretty_url,
            upload_method=flow.request.method.upper(),
            upload_headers={k: v for k, v in flow.request.headers.items()},
            multipart_field_name=multipart_field_name,
            extra_form_fields=list(extra_form_fields or []),
            is_presigned=is_presigned,
            presign_create_url=presign_create[0] if presign_create else None,
            presign_create_headers=presign_create[1] if presign_create else {},
            presign_create_body=presign_create[2] if presign_create else None,
            scotty_start_url=scotty[0] if scotty else None,
            scotty_start_headers=scotty[1] if scotty else {},
            entity_counts=counts,
            entities=entities,
            masked_preview=masked_preview,
            reason=reason,
            mask_mode=mask_mode,
            upload_path=request_path(flow),
            virtual_path=virtual_path,
        )
        self.state.add_held_upload(held_up)
        flow.response = build_synthetic_upload_receipt(
            flow,
            site=site,
            temp_file_id=temp_fid,
            file_name=file_name,
            mime_type=clean_mime,
            size=len(raw_bytes),
            is_presigned=is_presigned,
            upload_path=request_path(flow),
            virtual_path=virtual_path,
            extracted_preview=masked_preview,
        )
        await self.dpdp_client.post_event(
            {
                "request_id": req_id,
                "client_ip": client_ip,
                "host": host,
                "site": site,
                "kind": "file",
                "file_name": file_name,
                "entity_counts": counts,
                "findings": _summary_findings(entities),
                "masked_text": masked_preview,
                "reason": reason,
                "outcome": "HELD_PENDING_CONSENT",
                "mask_mode": mask_mode,
                "stage": "dpdp_scan",
                "latency_ms": latency_ms,
            }
        )
        return True

    async def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None:
            return

        host = flow.request.pretty_host.lower()
        path = request_path(flow)
        client_ip = get_client_ip(flow)
        site = self.config.site_for_host(host) or infer_site_for_host(host)

        if self.config.is_host_allowed(host):
            self._cache_presign_or_scotty_headers(flow, client_ip, host, site, path)

        if self._intercept_held_chatgpt_control(flow, host, path):
            return
        if self._intercept_held_kimi_control(flow, host, path):
            return
        if self._intercept_held_deepseek_control(flow, host, path):
            return
        if self._intercept_held_claude_control(flow, host, path):
            return

        pi_state = self._get_pi_state()
        is_presigned = (
            pi_state is not None
            and hasattr(pi_state, "get_presigned_upload")
            and pi_state.get_presigned_upload(host, path) is not None
        )
        if not (self.config.is_host_allowed(host) or is_presigned):
            return

        if self._is_user_blocked_in_pi(client_ip):
            return

        enabled, mask_mode = await self.dpdp_client.is_enabled()
        if not enabled:
            return

        # 1. Presigned upload (e.g. ChatGPT PUT to files.oaiusercontent.com) -> DPDP scans FIRST
        if is_presigned and flow.request.method.upper() in ("PUT", "POST"):
            presigned = pi_state.get_presigned_upload(host, path)
            comp = (flow.request.query.get("comp") or "").lower()
            raw_bytes: bytes | None = None

            if comp == "block":
                return
            if comp == "blocklist":
                if pi_state is not None and hasattr(pi_state, "has_upload_chunks") and pi_state.has_upload_chunks(client_ip, host, path):
                    block_ids = _parse_azure_blocklist(decode_request_body(flow.request))
                    raw_bytes = pi_state.pop_reassembled_upload(client_ip, host, path, block_ids=block_ids or None)
                else:
                    return
            else:
                cr = _parse_content_range(flow.request.headers.get("content-range", ""))
                if cr is not None:
                    start, end, total = cr
                    chunk_bytes = decode_request_body(flow.request)
                    if total is not None and end + 1 < total:
                        return
                    if (
                        total is not None
                        and end + 1 >= total
                        and pi_state is not None
                        and hasattr(pi_state, "has_upload_chunks")
                        and pi_state.has_upload_chunks(client_ip, host, path)
                    ):
                        pi_state.add_upload_chunk(client_ip, host, path, chunk_bytes, offset=start)
                        raw_bytes = pi_state.pop_reassembled_upload(client_ip, host, path)

            is_reassembled = raw_bytes is not None
            if raw_bytes is None:
                raw_bytes = decode_request_body(flow.request)
            if not raw_bytes:
                return

            temp_fid = presigned.file_id or f"dpdp-file-{uuid4().hex[:12]}"
            presign_create = self.state.get_presign_create(client_ip, presigned.site)
            quarantined = await self._scan_and_hold_upload(
                flow=flow,
                req_id=new_request_id(),
                client_ip=client_ip,
                host=host,
                site=presigned.site,
                file_name=presigned.file_name,
                mime_type=presigned.mime_type,
                raw_bytes=raw_bytes,
                temp_fid=temp_fid,
                is_presigned=True,
                mask_mode=mask_mode,
                presign_create=presign_create,
            )
            if not quarantined and is_reassembled:
                flow.metadata["dpdp_reassembled_bytes"] = {
                    "bytes": raw_bytes,
                    "file_name": presigned.file_name,
                    "mime": clean_mime_type(presigned.mime_type),
                }
            return

        adapter = self.registry.match(flow)
        if adapter is None:
            return

        # 2. Direct / chunked adapter upload -> DPDP scans FIRST
        if adapter.is_upload(flow):
            goog_cmd = flow.request.headers.get("x-goog-upload-command", "").lower()
            chunk_path = f"{path}?upload_id={flow.request.query.get('upload_id') or flow.request.query.get('uploadId') or ''}"
            if not (flow.request.query.get("upload_id") or flow.request.query.get("uploadId")):
                chunk_path = path

            reassembled_bytes: bytes | None = None
            resolved_name = ""
            resolved_mime = ""
            if goog_cmd:
                if "finalize" not in goog_cmd:
                    return
                if pi_state is not None and hasattr(pi_state, "has_upload_chunks") and pi_state.has_upload_chunks(client_ip, host, chunk_path):
                    meta = pi_state.get_upload_meta(client_ip, host, chunk_path)
                    if "upload" in goog_cmd:
                        body = decode_request_body(flow.request)
                        off_raw = flow.request.headers.get("x-goog-upload-offset")
                        offset = int(off_raw) if off_raw and off_raw.isdigit() else None
                        if body:
                            pi_state.add_upload_chunk(client_ip, host, chunk_path, body, offset=offset)
                    reassembled_bytes = pi_state.pop_reassembled_upload(client_ip, host, chunk_path)
                    if not reassembled_bytes:
                        return
                    resolved_name = (
                        flow.request.headers.get("x-goog-upload-file-name")
                        or flow.request.headers.get("x-file-name")
                        or (meta[0] if meta else "upload.bin")
                    )
                    resolved_mime = (
                        flow.request.headers.get("x-goog-upload-header-content-type")
                        or (meta[1] if meta else "application/octet-stream")
                    )
            else:
                cr = _parse_content_range(flow.request.headers.get("content-range", ""))
                if cr is not None:
                    start, end, total = cr
                    if total is not None and end + 1 < total:
                        return
                    if (
                        total is not None
                        and end + 1 >= total
                        and pi_state is not None
                        and hasattr(pi_state, "has_upload_chunks")
                        and pi_state.has_upload_chunks(client_ip, host, chunk_path)
                    ):
                        meta = pi_state.get_upload_meta(client_ip, host, chunk_path)
                        body = decode_request_body(flow.request)
                        pi_state.add_upload_chunk(client_ip, host, chunk_path, body, offset=start)
                        reassembled_bytes = pi_state.pop_reassembled_upload(client_ip, host, chunk_path)
                        if not reassembled_bytes:
                            return
                        resolved_name = flow.request.headers.get("x-file-name") or (meta[0] if meta else "upload.bin")
                        resolved_mime = flow.request.headers.get("content-type") or (meta[1] if meta else "application/octet-stream")

            if reassembled_bytes is None:
                try:
                    parsed_items = adapter.parse(flow)
                except Exception:
                    return
                if not parsed_items or parsed_items[0].scan_request.kind != "file":
                    return
                item = parsed_items[0]
                if not item.raw_bytes or item.scan_request.file is None:
                    return
                raw_bytes = item.raw_bytes
                resolved_name = item.scan_request.file.name
                resolved_mime = item.scan_request.file.mime
                req_id = item.scan_request.request_id
            else:
                raw_bytes = reassembled_bytes
                req_id = new_request_id()

            mp_field, extra_fields = _extract_multipart_details(flow)
            if adapter.site == "gemini":
                temp_fid = f"/contrib_service/dpdp_{uuid4().hex[:12]}"
            elif adapter.site == "claude":
                temp_fid = str(uuid4())
            else:
                temp_fid = f"dpdp-file-{uuid4().hex[:12]}"
            virtual_path = (
                f"/mnt/user-data/uploads/{temp_fid}/{resolved_name}"
                if adapter.site == "claude"
                else ""
            )
            scotty = self.state.pop_scotty_start(client_ip, host, chunk_path)
            quarantined = await self._scan_and_hold_upload(
                flow=flow,
                req_id=req_id,
                client_ip=client_ip,
                host=host,
                site=adapter.site,
                file_name=resolved_name,
                mime_type=resolved_mime,
                raw_bytes=raw_bytes,
                temp_fid=temp_fid,
                is_presigned=False,
                mask_mode=mask_mode,
                multipart_field_name=mp_field,
                extra_form_fields=extra_fields,
                scotty=scotty,
                virtual_path=virtual_path,
            )
            if not quarantined and reassembled_bytes is not None:
                flow.metadata["dpdp_reassembled_bytes"] = {
                    "bytes": raw_bytes,
                    "file_name": resolved_name,
                    "mime": clean_mime_type(resolved_mime),
                }
            return

        # 3. Prompt handling -> check pending consent OR scan in DPDP FIRST
        effective_site = adapter.site
        fake_ids = self.state.get_fake_ids(client_ip, effective_site)
        if fake_ids:
            adapter.rewrite_request(flow, fake_ids, self.state)  # type: ignore[arg-type]

        try:
            parsed_items = adapter.parse(flow)
        except Exception:
            return
        if not parsed_items or parsed_items[0].scan_request.kind != "prompt" or parsed_items[0].scan_request.prompt is None:
            return

        item = parsed_items[0]
        conv_id = item.conversation_id
        prompt_text = item.scan_request.prompt.text or ""
        held = self.state.get_held_prompt(client_ip, effective_site, conv_id)

        if held is not None:
            # 3a. User replied "no" / "stop" -> remove held request & reply with exact DPDP reason
            if is_consent_no(prompt_text):
                self.state.pop_held_prompt(client_ip, effective_site, conv_id)
                for hu in held.held_uploads:
                    self.state.pop_held_upload(hu.temp_file_id)

                has_prompt_pii = any(e.get("location") == "prompt" for e in held.entities) or (
                    bool(held.prompt_text.strip()) and not held.held_uploads
                )
                cancel_text = build_dpdp_cancelled_reply_text(
                    entity_counts=held.entity_counts,
                    has_file_pii=bool(held.held_uploads),
                    has_prompt_pii=has_prompt_pii,
                    entities=held.entities or None,
                    reason=held.reason,
                )
                directive = DPDPTextDirective(
                    verdict="BLOCK",
                    action="synthetic_reply",
                    reason="dpdp_cancelled",
                    model=item.model,
                    conversation_id=conv_id,
                    custom_text=cancel_text,
                )
                self._deliver_reply(
                    flow,
                    adapter=adapter,
                    item=item,
                    directive=directive,
                    client_ip=client_ip,
                    site=effective_site,
                )
                await self.dpdp_client.post_event(
                    {
                        "request_id": f"{held.request_id}-cancel",
                        "parent_request_id": held.request_id,
                        "client_ip": client_ip,
                        "host": host,
                        "site": effective_site,
                        "kind": "file" if held.held_uploads and not has_prompt_pii else "prompt",
                        "file_name": held.held_uploads[0].file_name if held.held_uploads else None,
                        "entity_counts": held.entity_counts,
                        "findings": _summary_findings(held.entities),
                        "masked_text": held.masked_preview,
                        "synthetic_text": cancel_text,
                        "reason": held.reason or "User declined DPDP masking; request removed.",
                        "outcome": "CANCELLED",
                        "mask_mode": held.mask_mode or mask_mode,
                        "stage": "dpdp_consent",
                    }
                )
                return

            # 3b. User replied "yes" / "mask" -> mask held files & prompt, scan in PI layer FIRST, then forward
            if is_consent_yes(prompt_text):
                self.state.pop_held_prompt(client_ip, effective_site, conv_id)
                file_id_map: dict[str, str] = {}
                merged_counts: dict[str, int] = dict(held.entity_counts)
                masked_file_preview = ""

                for hu in held.held_uploads:
                    self.state.pop_held_upload(hu.temp_file_id)
                    try:
                        masked_bytes, mask_info = await self.dpdp_client.mask_file(
                            request_id=held.request_id,
                            file_name=hu.file_name,
                            mime=hu.mime_type,
                            raw_bytes=hu.raw_bytes,
                        )
                        masked_file_preview = str(mask_info.get("masked_text") or "")
                        for k, v in (mask_info.get("entity_counts") or {}).items():
                            if k not in merged_counts:
                                merged_counts[k] = int(v)

                        # Scan masked file in the Prompt Injection layer BEFORE uploading to the main server.
                        pi_res, masked_sha = await self.pi_helper.scan_masked_file(
                            request_id=f"{held.request_id}-file",
                            client_ip=client_ip,
                            host=hu.host,
                            site=effective_site,  # type: ignore[arg-type]
                            file_name=hu.file_name,
                            mime=hu.mime_type,
                            masked_bytes=masked_bytes,
                        )
                        if pi_res.action not in ("forward", "warn_forward"):
                            block_text = (
                                "**Request Blocked by Security Gateway**\n\n"
                                "Your sanitized attached file was blocked by security policy checks after DPDP masking.\n\n"
                                f"**Reason:** {pi_res.reason}"
                            )
                            directive = DPDPTextDirective(
                                verdict="BLOCK",
                                action="synthetic_reply",
                                reason=pi_res.reason,
                                model=item.model,
                                conversation_id=conv_id,
                                custom_text=block_text,
                            )
                            self._deliver_reply(
                                flow,
                                adapter=adapter,
                                item=item,
                                directive=directive,
                                client_ip=client_ip,
                                site=effective_site,
                            )
                            await self.dpdp_client.post_event(
                                {
                                    "request_id": f"{held.request_id}-sent",
                                    "parent_request_id": held.request_id,
                                    "pi_request_id": pi_res.request_id,
                                    "pi_verdict": pi_res.verdict,
                                    "pi_reason": pi_res.reason,
                                    "client_ip": client_ip,
                                    "host": host,
                                    "site": effective_site,
                                    "kind": "file",
                                    "file_name": hu.file_name,
                                    "entity_counts": merged_counts,
                                    "findings": _summary_findings(held.entities),
                                    "masked_text": masked_file_preview or held.masked_preview,
                                    "synthetic_text": block_text,
                                    "reason": held.reason,
                                    "outcome": "MASKED_BLOCKED_BY_PI",
                                    "mask_mode": held.mask_mode or mask_mode,
                                    "stage": "pi_scan",
                                }
                            )
                            return

                        real_fid = await upload_masked_file_upstream(hu, masked_bytes)
                        if not real_fid:
                            raise RuntimeError("Upstream masked upload did not return a file ID")
                        file_id_map[hu.temp_file_id] = real_fid
                        if hu.virtual_path:
                            file_id_map[hu.virtual_path] = real_fid
                        await self.pi_helper.link_masked_file(
                            request_id=f"{held.request_id}-file",
                            sha256=masked_sha,
                            real_file_id=real_fid,
                        )
                    except Exception as exc:
                        logger.warning("Failed masking/scanning/uploading held file %s: %s", hu.file_name, exc)
                        err_text = (
                            "**DPDP Privacy Layer Error — Request Withheld**\n\n"
                            "Your attached file was withheld and **not** sent to the AI provider "
                            f"because safe PII masking/security scan failed ({exc})."
                        )
                        directive = DPDPTextDirective(
                            verdict="BLOCK",
                            action="synthetic_reply",
                            reason="dpdp_upload_error",
                            model=item.model,
                            conversation_id=conv_id,
                            custom_text=err_text,
                        )
                        self._deliver_reply(
                            flow,
                            adapter=adapter,
                            item=item,
                            directive=directive,
                            client_ip=client_ip,
                            site=effective_site,
                        )
                        await self.dpdp_client.post_event(
                            {
                                "request_id": f"{held.request_id}-err",
                                "parent_request_id": held.request_id,
                                "client_ip": client_ip,
                                "host": host,
                                "site": effective_site,
                                "kind": "file",
                                "file_name": hu.file_name,
                                "entity_counts": merged_counts,
                                "reason": f"DPDP masking/security scan failed: {exc}",
                                "synthetic_text": err_text,
                                "outcome": "ERROR",
                                "mask_mode": held.mask_mode or mask_mode,
                                "stage": "dpdp_mask",
                            }
                        )
                        return

                masked_prompt_text = held.prompt_text
                applied_mode = held.mask_mode or mask_mode
                if held.prompt_text.strip():
                    try:
                        m_resp = await self.dpdp_client.mask_prompt(
                            request_id=held.request_id,
                            client_ip=client_ip,
                            host=host,
                            site=effective_site,
                            text=held.prompt_text,
                        )
                        masked_prompt_text = str(m_resp.get("masked_text") or held.prompt_text)
                        applied_mode = str(m_resp.get("mask_mode") or applied_mode)
                    except Exception as exc:
                        logger.warning("Failed masking held prompt: %s", exc)
                        err_text = (
                            "**DPDP Privacy Layer Error — Request Withheld**\n\n"
                            "Your request was withheld and **not** sent to the AI provider "
                            "because sensitive prompt data could not be masked safely."
                        )
                        directive = DPDPTextDirective(
                            verdict="BLOCK",
                            action="synthetic_reply",
                            reason="dpdp_mask_error",
                            model=item.model,
                            conversation_id=conv_id,
                            custom_text=err_text,
                        )
                        self._deliver_reply(
                            flow,
                            adapter=adapter,
                            item=item,
                            directive=directive,
                            client_ip=client_ip,
                            site=effective_site,
                        )
                        return

                rewritten = rewrite_consent_yes_flow(
                    flow,
                    adapter=adapter,
                    held=held,
                    masked_prompt_text=masked_prompt_text,
                    file_id_map=file_id_map,
                    fake_ids=fake_ids,
                    state=self.state,
                )
                if not rewritten:
                    err_text = (
                        "**DPDP Privacy Layer Error — Request Withheld**\n\n"
                        "Your request was withheld and **not** sent to the AI provider "
                        "because the confirmation request could not be rewritten into the masked payload."
                    )
                    directive = DPDPTextDirective(
                        verdict="BLOCK",
                        action="synthetic_reply",
                        reason="dpdp_rewrite_error",
                        model=item.model,
                        conversation_id=conv_id,
                        custom_text=err_text,
                    )
                    self._deliver_reply(
                        flow,
                        adapter=adapter,
                        item=item,
                        directive=directive,
                        client_ip=client_ip,
                        site=effective_site,
                    )
                    await self.dpdp_client.post_event(
                        {
                            "request_id": f"{held.request_id}-err",
                            "parent_request_id": held.request_id,
                            "client_ip": client_ip,
                            "host": host,
                            "site": effective_site,
                            "kind": "file" if held.held_uploads and not held.prompt_text.strip() else "prompt",
                            "file_name": held.held_uploads[0].file_name if held.held_uploads else None,
                            "entity_counts": merged_counts,
                            "reason": "Failed to rewrite confirmation turn into masked payload.",
                            "synthetic_text": err_text,
                            "outcome": "ERROR",
                            "mask_mode": applied_mode,
                            "stage": "dpdp_mask",
                        }
                    )
                    return

                flow.metadata["dpdp_requires_pi_scan"] = True
                flow.metadata["dpdp_confirmed_masked"] = {
                    "request_id": f"{held.request_id}-sent",
                    "parent_request_id": held.request_id,
                    "client_ip": client_ip,
                    "host": host,
                    "site": effective_site,
                    "kind": "file" if held.held_uploads and not held.prompt_text.strip() else "prompt",
                    "file_name": held.held_uploads[0].file_name if held.held_uploads else None,
                    "entity_counts": merged_counts,
                    "findings": _summary_findings(held.entities),
                    "masked_text": masked_prompt_text if held.prompt_text.strip() else (masked_file_preview or held.masked_preview),
                    "reason": held.reason,
                    "mask_mode": applied_mode,
                    "model": item.model,
                    "conversation_id": conv_id,
                }
                return

            # 3c. Substantive prompt supersedes prior pending hold -> log SUPERSEDED, then scan new prompt
            self.state.pop_held_prompt(client_ip, effective_site, conv_id)
            current_fids = set(item.scan_request.prompt.file_ids or ())
            for hu in held.held_uploads:
                if hu.temp_file_id not in current_fids:
                    self.state.pop_held_upload(hu.temp_file_id)
            await self.dpdp_client.post_event(
                {
                    "request_id": f"{held.request_id}-superseded",
                    "parent_request_id": held.request_id,
                    "client_ip": client_ip,
                    "host": host,
                    "site": effective_site,
                    "kind": "file" if held.held_uploads else "prompt",
                    "file_name": held.held_uploads[0].file_name if held.held_uploads else None,
                    "entity_counts": held.entity_counts,
                    "findings": _summary_findings(held.entities),
                    "masked_text": held.masked_preview,
                    "reason": f"Superseded by a new prompt before user confirmed consent. Original reason: {held.reason}",
                    "outcome": "SUPERSEDED",
                    "mask_mode": held.mask_mode or mask_mode,
                    "stage": "dpdp_consent",
                }
            )

        # 4. Scan new prompt in DPDP FIRST
        attached_held: list[HeldUpload] = []
        seen_held_ids: set[str] = set()
        for fid in item.scan_request.prompt.file_ids:
            hu = self.state.find_held_upload(fid, client_ip=client_ip, site=adapter.site)
            if hu is not None and hu.temp_file_id not in seen_held_ids:
                seen_held_ids.add(hu.temp_file_id)
                attached_held.append(hu)

        if item.scan_request.prompt.history:
            client_held = self.state.get_held_uploads_for_client(client_ip, adapter.site)
            if client_held:
                for hist in item.scan_request.prompt.history:
                    if hist.role == "attachment" and hist.text.startswith("[") and "]\n" in hist.text:
                        fname = hist.text[1 : hist.text.index("]\n")]
                        for hu in client_held:
                            if hu.file_name == fname and hu.temp_file_id not in seen_held_ids:
                                seen_held_ids.add(hu.temp_file_id)
                                attached_held.append(hu)

        target_file_field: str | None = None
        try:
            req_json = parse_json_body(flow.request)
            if isinstance(req_json, dict):
                for key in ("wiggle_files", "files_v2", "files", "file_attachments", "ref_file_ids", "file_ids"):
                    val = req_json.get(key)
                    if isinstance(val, list) and val:
                        target_file_field = key
                        break
        except ValueError:
            pass

        t0 = time.perf_counter()
        prompt_scan: dict[str, Any] = {}
        if prompt_text.strip():
            try:
                prompt_scan = await self.dpdp_client.scan_prompt(
                    request_id=item.scan_request.request_id,
                    client_ip=client_ip,
                    host=host,
                    site=adapter.site,
                    text=prompt_text,
                )
            except Exception as exc:
                logger.warning("DPDP /dpdp/scan failed: %s", exc)
                if self.fail_policy == "closed":
                    err_text = (
                        "**DPDP Privacy Layer Unavailable — Request Withheld**\n\n"
                        f"Your request was withheld locally because the DPDP scanner could not inspect it ({exc})."
                    )
                    directive = DPDPTextDirective(
                        verdict="BLOCK",
                        action="synthetic_reply",
                        reason="dpdp_scan_error",
                        model=item.model,
                        conversation_id=conv_id,
                        custom_text=err_text,
                    )
                    self._deliver_reply(
                        flow,
                        adapter=adapter,
                        item=item,
                        directive=directive,
                        client_ip=client_ip,
                        site=site,
                    )
                    return
                prompt_scan = {}

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        prompt_has_pii = bool(prompt_scan.get("has_pii"))
        if not prompt_has_pii and not attached_held:
            flow.metadata["dpdp_clean_scan"] = {
                "request_id": item.scan_request.request_id,
                "kind": "prompt",
                "file_name": None,
                "mask_mode": mask_mode,
                "latency_ms": latency_ms,
            }
            return

        combined_counts: dict[str, int] = dict(prompt_scan.get("entity_counts") or {})
        combined_entities: list[dict[str, Any]] = [
            {**ent, "location": "prompt"}
            for ent in (prompt_scan.get("entities") or [])
            if isinstance(ent, dict)
        ]
        file_names: list[str] = []
        for hu in attached_held:
            file_names.append(hu.file_name)
            combined_entities.extend(hu.entities)
            for k, v in hu.entity_counts.items():
                combined_counts[k] = combined_counts.get(k, 0) + v

        prompt_masked_preview = str(prompt_scan.get("masked_text") or "") if prompt_has_pii else ""
        file_masked_previews = [hu.masked_preview for hu in attached_held if hu.masked_preview]
        if prompt_masked_preview and file_masked_previews:
            masked_preview = f"{prompt_masked_preview}\n\n[Attached File Extracted Preview]\n" + "\n\n".join(
                file_masked_previews
            )
        else:
            masked_preview = prompt_masked_preview or (file_masked_previews[0] if file_masked_previews else "")
        exact_reason = build_dpdp_reason_text(
            entity_counts=combined_counts,
            has_prompt_pii=prompt_has_pii,
            has_file_pii=bool(attached_held),
        )

        held_prompt = HeldPrompt(
            request_id=item.scan_request.request_id,
            client_ip=client_ip,
            site=adapter.site,
            host=host,
            conversation_id=conv_id,
            user_message_id=item.user_message_id,
            parent_message_id=item.parent_message_id,
            prompt_text=prompt_text,
            file_ids=list(item.scan_request.prompt.file_ids),
            held_uploads=attached_held,
            entity_counts=combined_counts,
            entities=combined_entities,
            masked_preview=masked_preview,
            reason=exact_reason,
            mask_mode=mask_mode,
            target_file_field=target_file_field,
        )
        self.state.add_held_prompt(held_prompt)

        reply_text = build_dpdp_consent_reply_text(
            entity_counts=combined_counts,
            masked_preview=masked_preview,
            prompt_masked_preview=prompt_masked_preview,
            file_masked_previews=file_masked_previews or None,
            file_names=file_names or None,
            entities=combined_entities or None,
            has_prompt_pii=prompt_has_pii,
            has_file_pii=bool(attached_held),
            mask_mode=mask_mode,
            reason=exact_reason,
        )
        directive = DPDPTextDirective(
            verdict="FLAG",
            action="synthetic_reply",
            reason="dpdp_sensitive_data",
            model=item.model,
            conversation_id=conv_id,
            custom_text=reply_text,
        )
        self._deliver_reply(
            flow,
            adapter=adapter,
            item=item,
            directive=directive,
            client_ip=client_ip,
            site=adapter.site,
        )

        await self.dpdp_client.post_event(
            {
                "request_id": item.scan_request.request_id,
                "client_ip": client_ip,
                "host": host,
                "site": adapter.site,
                "kind": "file" if attached_held and not prompt_has_pii else "prompt",
                "file_name": file_names[0] if file_names else None,
                "entity_counts": combined_counts,
                "findings": _summary_findings(combined_entities),
                "masked_text": masked_preview,
                "synthetic_text": reply_text,
                "reason": exact_reason,
                "outcome": "HELD_PENDING_CONSENT",
                "mask_mode": mask_mode,
                "stage": "dpdp_scan",
                "latency_ms": latency_ms,
            }
        )


addons = [DPDPPreAddon()]
