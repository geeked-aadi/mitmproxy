"""Synthetic replies, upload receipts, upstream masked-file upload, and prompt rewriting."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse
from uuid import uuid4

import httpx
from mitmproxy import http

from proxy.adapters.base import (
    SiteAdapter,
    make_json_response,
    request_path,
    set_json_request_body,
)
from proxy.adapters.kimi import _decode_connect_frames, _encode_connect_frame
from proxy.body import decode_request_body, parse_json_body
from proxy.models import clean_mime_type
from dpdp_proxy.state import DPDPProxyState, HeldPrompt, HeldUpload

logger = logging.getLogger("dpdp_proxy.rewriter")

_YES_WORDS = frozenset(
    {
        "yes",
        "y",
        "proceed",
        "confirm",
        "yes please",
        "yes, proceed",
        "ok",
        "okay",
        "mask",
        "mask it",
        "yes mask",
        "yes, mask",
        "redact",
        "send masked",
    }
)
_NO_WORDS = frozenset(
    {
        "no",
        "n",
        "cancel",
        "abort",
        "stop",
        "no thanks",
        "stop it",
        "stop request",
        "remove",
        "discard",
        "decline",
        "reject",
    }
)

_HOP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "accept-encoding",
    }
)


def is_consent_yes(text: str) -> bool:
    return text.strip().lower() in _YES_WORDS


def is_consent_no(text: str) -> bool:
    return text.strip().lower() in _NO_WORDS


def build_dpdp_reason_text(
    *,
    entity_counts: dict[str, int],
    has_prompt_pii: bool = True,
    has_file_pii: bool = False,
) -> str:
    """Build a clear, zero-PII DPDP withholding/removal reason mentioning only 'prompt' / 'attached file'."""
    if has_prompt_pii and has_file_pii:
        scope = "prompt and attached file"
    elif has_file_pii:
        scope = "attached file"
    else:
        scope = "prompt"
    if not entity_counts:
        return f"Withheld under DPDP Act policy: sensitive personal data detected in {scope}."
    total = sum(int(v) for v in entity_counts.values())
    parts = [f"{k} x{v}" for k, v in sorted(entity_counts.items())]
    return f"Withheld under DPDP Act policy: detected {total} sensitive personal data item(s) in {scope} ({', '.join(parts)})."


def _format_findings_lines(
    *,
    entities: list[dict[str, Any]] | None,
    entity_counts: dict[str, int],
    scope: str,
) -> list[str]:
    lines: list[str] = []
    if entities:
        lines.extend(["", "**Detected Findings**"])
        max_items = 10
        for idx, ent in enumerate(entities[:max_items], start=1):
            etype = str(ent.get("entity_type") or "PII")
            raw_loc = str(ent.get("location") or scope).strip()
            loc = "attached file" if "document" in raw_loc.lower() else raw_loc
            line_no = ent.get("line")
            if line_no is not None and "line " not in loc:
                loc = f"{loc}, line {line_no}"
            lines.append(f"{idx}. **{etype}**")
            lines.append(f"   - **Location:** `{loc}`")
            preview = str(ent.get("masked_preview") or "").strip()
            if preview:
                escaped = preview.replace("`", "'")
                lines.append(f"   - **Redacted match:** `{escaped}`")
            source = str(ent.get("source") or "").strip()
            conf = ent.get("confidence")
            if source and isinstance(conf, (int, float)):
                lines.append(f"   - **Detector:** `{source}` (confidence `{float(conf):.0%}`)")
            elif source:
                lines.append(f"   - **Detector:** `{source}`")
        if len(entities) > max_items:
            lines.append(f"- ...and {len(entities) - max_items} additional finding(s).")
    elif entity_counts:
        lines.extend(["", "**Detected Findings**"])
        for idx, (etype, count) in enumerate(sorted(entity_counts.items()), start=1):
            lines.append(f"{idx}. **{etype}** ({count} occurrence{'s' if count != 1 else ''})")
            lines.append(f"   - **Location:** `{scope}`")
    return lines


def _clean_preview_block(text: str, *, limit: int = 1200) -> str:
    cleaned = text.replace("\r\n", "\n").strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit].rstrip() + "\n... [truncated]"
    return cleaned.replace("```", "'''")


def build_dpdp_consent_reply_text(
    *,
    entity_counts: dict[str, int],
    masked_preview: str = "",
    prompt_masked_preview: str = "",
    file_masked_previews: list[str] | None = None,
    file_names: list[str] | None = None,
    entities: list[dict[str, Any]] | None = None,
    has_prompt_pii: bool = True,
    has_file_pii: bool = False,
    mask_mode: str = "MASK",
    reason: str = "",
) -> str:
    """Format a structured synthetic DPDP reply asking whether to mask PII ('yes') or stop/remove ('no')."""
    has_files = has_file_pii or bool(file_names)
    if has_prompt_pii and has_files:
        scope = "prompt and attached file"
    elif has_files:
        scope = "attached file"
    else:
        scope = "prompt"

    exact_reason = (reason or "").strip() or build_dpdp_reason_text(
        entity_counts=entity_counts,
        has_prompt_pii=has_prompt_pii,
        has_file_pii=has_files,
    )

    lines = [
        "**Sensitive Data Detected — Request Withheld Pending Consent (DPDP Privacy Layer)**",
        "",
        (
            f"Your {scope} was **withheld** locally and has **not** been forwarded to the AI provider "
            "because unmasked Personal Identifiable Information (PII) / sensitive personal data was "
            "detected under the DPDP Act policy."
        ),
        "",
        f"**Reason:** {exact_reason}",
    ]
    lines.extend(_format_findings_lines(entities=entities, entity_counts=entity_counts, scope=scope))

    file_previews = [p for p in (file_masked_previews or []) if p and p.strip()]
    if not file_previews and has_files and not has_prompt_pii and masked_preview.strip():
        file_previews = [masked_preview]

    if prompt_masked_preview.strip():
        lines.extend(
            [
                "",
                f"**Sanitized Prompt Preview ({mask_mode}) — Forwarded on `yes`:**",
                "```text",
                _clean_preview_block(prompt_masked_preview, limit=600),
                "```",
            ]
        )
    elif masked_preview.strip() and not file_previews:
        lines.extend(
            [
                "",
                f"**Sanitized Preview ({mask_mode}) — Forwarded on `yes`:**",
                "```text",
                _clean_preview_block(masked_preview, limit=600),
                "```",
            ]
        )

    for idx, fprev in enumerate(file_previews, start=1):
        label = (
            f"**Extracted Data from Attached File #{idx} (PII-{mask_mode} — Forwarded to Security & AI Layers on `yes`):**"
            if len(file_previews) > 1
            else f"**Extracted Data from Attached File (PII-{mask_mode} — Forwarded to Security & AI Layers on `yes`):**"
        )
        lines.extend(
            [
                "",
                label,
                "```text",
                _clean_preview_block(fprev, limit=1200),
                "```",
            ]
        )

    lines.extend(
        [
            "",
            "**Action Required — Choose how to proceed:**",
            "- Reply **`yes`** (or `mask` / `proceed`) to mask/redact the detected PII, send the sanitized data above through the **Prompt Injection Security Gateway**, and deliver to the AI provider if cleared.",
            "- Reply **`no`** (or `stop` / `cancel`) to stop and permanently remove this request and any attached file locally (no data will be sent).",
        ]
    )
    return "\n".join(lines)


def build_dpdp_cancelled_reply_text(
    *,
    entity_counts: dict[str, int] | None = None,
    has_file_pii: bool = False,
    has_prompt_pii: bool = True,
    entities: list[dict[str, Any]] | None = None,
    reason: str = "",
) -> str:
    """Format a structured synthetic DPDP reply when the user cancels/stops a withheld request."""
    counts = entity_counts or {}
    if has_prompt_pii and has_file_pii:
        scope = "prompt and attached file"
    elif has_file_pii:
        scope = "attached file"
    else:
        scope = "prompt"
    exact_reason = (reason or "").strip() or build_dpdp_reason_text(
        entity_counts=counts,
        has_prompt_pii=has_prompt_pii,
        has_file_pii=has_file_pii,
    )
    lines = [
        "**Request Cancelled & Removed (DPDP Privacy Layer)**",
        "",
        f"Your held {scope} has been **stopped and removed** locally and was **not** forwarded to the AI provider.",
        "",
        f"**Reason:** {exact_reason} User chose to stop/cancel rather than mask the detected sensitive personal data.",
    ]
    lines.extend(_format_findings_lines(entities=entities, entity_counts=counts, scope=scope))
    lines.extend(
        [
            "",
            "**Status:** All held prompt content and any attached file have been discarded locally. No unmasked personal data left the gateway.",
        ]
    )
    return "\n".join(lines)


def build_synthetic_upload_receipt(
    flow: http.HTTPFlow,
    *,
    site: str,
    temp_file_id: str,
    file_name: str,
    mime_type: str,
    size: int,
    is_presigned: bool = False,
    upload_path: str = "",
    virtual_path: str = "",
    extracted_preview: str = "",
) -> http.Response:
    """Return a site-compatible 200/201 upload receipt without forwarding raw PII bytes upstream."""
    extra_headers: dict[str, str] = {}
    origin = flow.request.headers.get("origin")
    if origin:
        extra_headers["Access-Control-Allow-Origin"] = origin
        extra_headers["Access-Control-Allow-Credentials"] = "true"

    host = flow.request.pretty_host.lower()
    if is_presigned and ("oaiusercontent.com" in host or "blob.core" in host):
        extra_headers["ETag"] = '"dpdp-held"'
        return http.Response.make(201, b"", extra_headers)

    if site == "claude":
        clean_mime = clean_mime_type(mime_type)
        file_kind = "image" if clean_mime.startswith("image/") else "document"
        created_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        low_path = (upload_path or request_path(flow)).lower()
        resolved_path = virtual_path or f"/mnt/user-data/uploads/{temp_file_id}/{file_name}"
        if "convert_document" in low_path:
            return make_json_response(
                {
                    "file_name": file_name,
                    "file_type": clean_mime,
                    "file_size": size,
                    "extracted_content": extracted_preview or f"[DPDP Privacy Layer: pending consent for {file_name}]",
                    "file_uuid": temp_file_id,
                    "uuid": temp_file_id,
                    "id": temp_file_id,
                },
                status=200,
                extra_headers=extra_headers,
            )
        if "wiggle" in low_path:
            return make_json_response(
                {
                    "success": True,
                    "status": "ready",
                    "path": resolved_path,
                    "sanitized_name": file_name,
                    "size_bytes": size,
                    "file_kind": file_kind,
                    "file_type": clean_mime,
                    "file_uuid": temp_file_id,
                    "uuid": temp_file_id,
                    "id": temp_file_id,
                    "file_name": file_name,
                    "file_size": size,
                    "mime_type": clean_mime,
                    "created_at": created_at,
                },
                status=200,
                extra_headers=extra_headers,
            )
        return make_json_response(
            {
                "file_uuid": temp_file_id,
                "uuid": temp_file_id,
                "id": temp_file_id,
                "success": True,
                "status": "ready",
                "path": resolved_path,
                "file_name": file_name,
                "sanitized_name": file_name,
                "file_size": size,
                "size_bytes": size,
                "file_kind": file_kind,
                "file_type": clean_mime,
                "mime_type": clean_mime,
                "created_at": created_at,
                "extracted_content": extracted_preview or f"[DPDP Privacy Layer: pending consent for {file_name}]",
                "thumbnail_url": None,
                "preview_url": None,
            },
            status=200,
            extra_headers=extra_headers,
        )

    if site == "gemini":
        body = temp_file_id.encode("utf-8")
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Content-Length": str(len(body)),
            **extra_headers,
        }
        return http.Response.make(200, body, headers)

    if "deepseek" in host:
        return make_json_response(
            {
                "code": 0,
                "msg": "",
                "data": {
                    "biz_data": {
                        "id": temp_file_id,
                        "file_name": file_name,
                        "file_size": size,
                        "file_type": clean_mime_type(mime_type),
                        "token_usage": max(1, size // 4),
                        "status": "SUCCESS",
                        "error_code": None,
                        "error_msg": None,
                    }
                },
            },
            status=200,
            extra_headers=extra_headers,
        )

    if "kimi" in host or "moonshot" in host:
        return make_json_response(
            {"id": temp_file_id, "file_id": temp_file_id, "name": file_name, "status": "parsed"},
            status=200,
            extra_headers=extra_headers,
        )

    # ChatGPT direct multipart / OpenAI API /v1/files
    return make_json_response(
        {
            "status": "success",
            "id": temp_file_id,
            "file_id": temp_file_id,
            "object": "file",
            "filename": file_name,
            "bytes": size,
            "mime_type": mime_type,
        },
        status=200,
        extra_headers=extra_headers,
    )


def _clean_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _HOP_HEADERS}


def _extract_file_id_from_response(resp: httpx.Response, site: str) -> str | None:
    try:
        data = resp.json()
    except Exception:
        text = resp.text.strip()
        return text.splitlines()[0].strip() if text and not text.startswith("<") else None

    if isinstance(data, dict):
        inner = data.get("data")
        if isinstance(inner, dict):
            biz = inner.get("biz_data")
            if isinstance(biz, dict) and isinstance(biz.get("id"), str):
                return biz["id"]
            if isinstance(inner.get("id"), str):
                return inner["id"]
        for key in ("file_id", "file_uuid", "uuid", "id"):
            if isinstance(data.get(key), str) and data[key]:
                return data[key]
        for key in ("path", "file_path"):
            if isinstance(data.get(key), str) and data[key]:
                return data[key]
    return None


async def upload_masked_file_upstream(
    held: HeldUpload,
    masked_bytes: bytes,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> str | None:
    """Replay the quarantined upload with masked_bytes so upstream receives only masked data."""
    async with httpx.AsyncClient(
        timeout=30.0,
        http2=(transport is None),
        transport=transport,
        trust_env=(transport is not None),
    ) as client:
        # ChatGPT presigned flow: create fresh reservation matching masked byte size if we captured it
        if held.site == "chatgpt" and held.is_presigned:
            upload_url = held.upload_url
            real_file_id = held.temp_file_id
            if held.presign_create_url and held.presign_create_body is not None:
                create_body = dict(held.presign_create_body)
                create_body["file_size"] = len(masked_bytes)
                create_resp = await client.post(
                    held.presign_create_url,
                    headers=_clean_headers(held.presign_create_headers),
                    json=create_body,
                )
                create_resp.raise_for_status()
                cdata = create_resp.json()
                upload_url = cdata.get("upload_url") or cdata.get("presigned_url") or upload_url
                real_file_id = cdata.get("file_id") or cdata.get("id") or real_file_id

            put_headers = _clean_headers(held.upload_headers)
            put_headers["Content-Type"] = held.mime_type or "application/octet-stream"
            put_resp = await client.put(upload_url, headers=put_headers, content=masked_bytes)
            put_resp.raise_for_status()

            if held.finalize_url:
                fin_headers = _clean_headers(held.finalize_headers)
                fin_url = held.finalize_url.replace(held.temp_file_id, real_file_id)
                fin_body = held.finalize_body or b"{}"
                try:
                    fin_json = json.loads(fin_body.decode("utf-8"))
                    if isinstance(fin_json, dict) and "file_id" in fin_json:
                        fin_json["file_id"] = real_file_id
                        fin_body = json.dumps(fin_json).encode("utf-8")
                except Exception:
                    pass
                fin_resp = await client.post(fin_url, headers=fin_headers, content=fin_body)
                fin_resp.raise_for_status()
            return real_file_id

        # Gemini Scotty upload
        if held.site == "gemini" and held.scotty_start_url:
            start_headers = _clean_headers(held.scotty_start_headers)
            start_resp = await client.post(held.scotty_start_url, headers=start_headers, content=b"")
            start_resp.raise_for_status()
            target_url = start_resp.headers.get("x-goog-upload-url") or held.upload_url
            fin_headers = _clean_headers(held.upload_headers)
            fin_headers["x-goog-upload-command"] = "upload, finalize"
            fin_headers["x-goog-upload-offset"] = "0"
            fin_resp = await client.put(target_url, headers=fin_headers, content=masked_bytes)
            fin_resp.raise_for_status()
            return _extract_file_id_from_response(fin_resp, held.site) or held.temp_file_id

        # Standard multipart or raw PUT/POST upload (Claude, DeepSeek, Kimi, ChatGPT multipart, OpenAI API)
        headers = _clean_headers(held.upload_headers)
        ct = headers.get("content-type", "").lower()
        clean_mime = clean_mime_type(held.mime_type)
        if "multipart/" in ct or held.upload_method.upper() == "POST":
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            multipart_fields: list[tuple[str, Any]] = []
            for k, v in (held.extra_form_fields or []):
                val = str(len(masked_bytes)) if k.lower() in ("file_size", "size", "size_bytes") else v
                multipart_fields.append((k, (None, val)))
            multipart_fields.append(
                (held.multipart_field_name, (held.file_name, masked_bytes, clean_mime))
            )
            resp = await client.post(held.upload_url, headers=headers, files=multipart_fields)
        else:
            resp = await client.request(held.upload_method, held.upload_url, headers=headers, content=masked_bytes)
        resp.raise_for_status()
        real_fid = _extract_file_id_from_response(resp, held.site) or held.temp_file_id
        if "deepseek" in held.host.lower() and real_fid and real_fid != held.temp_file_id:
            try:
                rdata = resp.json()
                biz = (rdata.get("data") or {}).get("biz_data") if isinstance(rdata, dict) else None
                status = str((biz or {}).get("status") or "").upper()
                if status and status not in ("SUCCESS", "PARSED", "DONE"):
                    poll_headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
                    poll_headers["Content-Type"] = "application/json"
                    poll_url = f"https://{held.host}/api/v0/file/fetch_files"
                    for _ in range(10):
                        await asyncio.sleep(0.35)
                        poll_resp = await client.post(poll_url, headers=poll_headers, json={"file_ids": [real_fid]})
                        if poll_resp.status_code >= 400:
                            break
                        pdata = poll_resp.json()
                        files = ((pdata.get("data") or {}).get("biz_data") or {}).get("files") or []
                        if files and str(files[0].get("status") or "").upper() in ("SUCCESS", "PARSED", "DONE", "FAILED"):
                            break
            except Exception:
                pass
        return real_fid


def _replace_file_ids_in_obj(node: Any, file_id_map: dict[str, str]) -> Any:
    if not file_id_map:
        return node
    if isinstance(node, str):
        out = node
        for old_id, new_id in sorted(file_id_map.items(), key=lambda kv: len(kv[0]), reverse=True):
            if old_id in out:
                out = out.replace(old_id, new_id)
        return out
    if isinstance(node, list):
        return [_replace_file_ids_in_obj(item, file_id_map) for item in node]
    if isinstance(node, dict):
        return {k: _replace_file_ids_in_obj(v, file_id_map) for k, v in node.items()}
    return node


def _contains_any_id(node: Any, target_ids: set[str]) -> bool:
    if not target_ids:
        return True
    if isinstance(node, str):
        return any(tid in node for tid in target_ids)
    if isinstance(node, list):
        return any(_contains_any_id(item, target_ids) for item in node)
    if isinstance(node, dict):
        return any(_contains_any_id(v, target_ids) for v in node.values())
    return False


def _attach_missing_real_files(
    data: dict[str, Any],
    *,
    site: str,
    host: str,
    file_id_map: dict[str, str],
    held: HeldPrompt,
) -> None:
    """Attach newly uploaded masked file_ids when the browser's 'yes' turn omitted temp_file_ids."""
    if not file_id_map:
        return
    real_ids = list(dict.fromkeys(rid for rid in file_id_map.values() if rid))
    missing = [rid for rid in real_ids if not _contains_any_id(data, {rid})]
    if not missing:
        return

    if site == "claude":
        target_key = (
            held.target_file_field
            if held.target_file_field in ("files", "wiggle_files", "files_v2", "file_attachments")
            else "files"
        )
        files = data.get(target_key)
        if isinstance(files, list):
            for rid in missing:
                if rid not in files:
                    files.append(rid)
        elif target_key != "files" and isinstance(data.get("files"), list):
            for rid in missing:
                if rid not in data["files"]:
                    data["files"].append(rid)
        else:
            data[target_key] = list(missing)
    elif site == "chatgpt":
        msgs = data.get("messages")
        if isinstance(msgs, list) and msgs and isinstance(msgs[-1], dict):
            meta = msgs[-1].setdefault("metadata", {})
            if isinstance(meta, dict):
                atts = meta.setdefault("attachments", [])
                if isinstance(atts, list):
                    for idx, rid in enumerate(missing):
                        hu = held.held_uploads[idx] if idx < len(held.held_uploads) else None
                        atts.append(
                            {
                                "id": rid,
                                "name": hu.file_name if hu else "attachment",
                                "mimeType": hu.mime_type if hu else "application/octet-stream",
                            }
                        )
    elif "deepseek" in host:
        target_key = held.target_file_field if held.target_file_field in ("ref_file_ids", "file_ids", "files") else "ref_file_ids"
        refs = data.get(target_key)
        if isinstance(refs, list):
            refs.extend(rid for rid in missing if rid not in refs)
        else:
            data[target_key] = list(missing)
    elif "kimi" in host or "moonshot" in host:
        msg = data.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("blocks"), list):
            for rid in missing:
                msg["blocks"].append({"file": {"id": rid}})
        else:
            refs = data.get("refs")
            if isinstance(refs, list):
                refs.extend(rid for rid in missing if rid not in refs)
            else:
                data["refs"] = list(missing)
    elif site == "api":
        if "messages" in data and isinstance(data["messages"], list) and data["messages"]:
            last = data["messages"][-1]
            if isinstance(last, dict) and isinstance(last.get("content"), list):
                for rid in missing:
                    if host == "api.anthropic.com":
                        last["content"].append({"type": "document", "source": {"type": "file", "file_id": rid}})
                    else:
                        last["content"].append({"type": "file", "file": {"file_id": rid}})


def _attach_missing_gemini_files(
    inner: list[Any],
    *,
    file_id_map: dict[str, str],
    held: HeldPrompt,
) -> None:
    if not file_id_map or not inner or not isinstance(inner[0], list):
        return
    real_ids = list(dict.fromkeys(rid for rid in file_id_map.values() if rid))
    missing = [rid for rid in real_ids if not _contains_any_id(inner, {rid})]
    if not missing:
        return
    while len(inner[0]) <= 3:
        inner[0].append(None)
    if not isinstance(inner[0][3], list):
        inner[0][3] = []
    for idx, rid in enumerate(missing):
        hu = held.held_uploads[idx] if idx < len(held.held_uploads) else None
        inner[0][3].append([[rid, 1], hu.file_name if hu else "upload.bin"])


def _strip_stateless_consent_history(
    items: list[Any],
    *,
    held_prompt_text: str,
) -> None:
    """Remove trailing DPDP synthetic consent reply and prior unmasked user turn in stateless API arrays."""
    if len(items) < 2:
        return
    # Walk backward before the current final user turn ("yes")
    idx = len(items) - 2
    if idx >= 0 and isinstance(items[idx], dict):
        role = str(items[idx].get("role") or "").lower()
        content = str(items[idx].get("content") or items[idx].get("parts") or "")
        if role in ("assistant", "model") and "Sensitive Data Detected" in content:
            items.pop(idx)
            idx -= 1
            if idx >= 0 and isinstance(items[idx], dict):
                prev_role = str(items[idx].get("role") or "").lower()
                prev_text = str(items[idx].get("content") or "")
                if prev_role == "user" and (
                    not held_prompt_text or prev_text.strip() == held_prompt_text.strip()
                ):
                    items.pop(idx)


def rewrite_consent_yes_flow(
    flow: http.HTTPFlow,
    *,
    adapter: SiteAdapter,
    held: HeldPrompt,
    masked_prompt_text: str,
    file_id_map: dict[str, str],
    fake_ids: set[str],
    state: DPDPProxyState,
) -> bool:
    """Rewrite the incoming 'yes' flow into the masked original prompt + real file_ids."""
    site = adapter.site
    host = flow.request.pretty_host.lower()
    path = request_path(flow)

    # First strip DPDP fake IDs using adapter's own rewrite_request
    if fake_ids:
        adapter.rewrite_request(flow, fake_ids, state)  # type: ignore[arg-type]

    if site == "gemini":
        raw_bytes = decode_request_body(flow.request)
        text = raw_bytes.decode("utf-8", errors="replace")
        ct = flow.request.headers.get("content-type", "").lower()
        pairs: list[tuple[str, str]] | None = None
        try:
            if "application/x-www-form-urlencoded" in ct or "f.req=" in text:
                pairs = parse_qsl(text, keep_blank_values=True)
                freq_val = next((v for k, v in pairs if k == "f.req"), "{}")
                outer = json.loads(freq_val)
            else:
                outer = json.loads(text)
        except (ValueError, json.JSONDecodeError):
            return False

        is_stream_gen = (
            isinstance(outer, list)
            and len(outer) >= 2
            and isinstance(outer[1], str)
        )
        is_batchexecute = (
            isinstance(outer, list)
            and bool(outer)
            and isinstance(outer[0], list)
            and bool(outer[0])
            and isinstance(outer[0][0], list)
            and len(outer[0][0]) >= 2
            and isinstance(outer[0][0][1], str)
        )
        try:
            if is_stream_gen:
                inner = json.loads(outer[1])
            elif is_batchexecute:
                inner = json.loads(outer[0][0][1])
            else:
                inner = outer
        except (ValueError, json.JSONDecodeError):
            return False

        if not isinstance(inner, list) or not inner:
            return False
        if isinstance(inner[0], list) and inner[0]:
            inner[0][0] = masked_prompt_text
            if file_id_map and len(inner[0]) > 3:
                inner[0][3] = _replace_file_ids_in_obj(inner[0][3], file_id_map)
        elif isinstance(inner[0], str):
            inner[0] = masked_prompt_text
        if file_id_map:
            inner = _replace_file_ids_in_obj(inner, file_id_map)
            _attach_missing_gemini_files(inner, file_id_map=file_id_map, held=held)

        new_inner = json.dumps(inner, ensure_ascii=False, separators=(",", ":"))
        if is_stream_gen:
            outer[1] = new_inner
        elif is_batchexecute:
            outer[0][0][1] = new_inner
        else:
            outer = inner

        if pairs is not None:
            new_freq = json.dumps(outer, ensure_ascii=False, separators=(",", ":"))
            encoded = urlencode([(k, new_freq if k == "f.req" else v) for k, v in pairs]).encode("utf-8")
        else:
            encoded = json.dumps(outer, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        flow.request.headers.pop("transfer-encoding", None)
        flow.request.content = encoded
        return True

    if "kimi" in host or "moonshot" in host:
        raw = decode_request_body(flow.request)
        frames = _decode_connect_frames(raw)
        if not frames:
            return False
        data = frames[0]
        if isinstance(data.get("message"), dict):
            blocks = data["message"].get("blocks")
            if isinstance(blocks, list) and blocks:
                for blk in blocks:
                    if isinstance(blk, dict) and isinstance(blk.get("text"), dict):
                        blk["text"]["content"] = masked_prompt_text
                        break
            else:
                data["message"]["content"] = masked_prompt_text
        elif isinstance(data.get("messages"), list) and data["messages"]:
            data["messages"][-1]["content"] = masked_prompt_text
        elif "prompt" in data:
            data["prompt"] = masked_prompt_text
        if file_id_map:
            data = _replace_file_ids_in_obj(data, file_id_map)
            _attach_missing_real_files(data, site=site, host=host, file_id_map=file_id_map, held=held)
        if "connect+" in flow.request.headers.get("content-type", "").lower():
            flow.request.content = _encode_connect_frame(data)
        else:
            set_json_request_body(flow, data)
        return True

    try:
        data = parse_json_body(flow.request)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False

    if site == "chatgpt":
        msgs = data.get("messages")
        if isinstance(msgs, list) and msgs:
            target = msgs[-1]
            if isinstance(target, dict):
                content = target.get("content")
                if isinstance(content, dict) and isinstance(content.get("parts"), list):
                    replaced = False
                    for idx, part in enumerate(content["parts"]):
                        if isinstance(part, str):
                            content["parts"][idx] = masked_prompt_text
                            replaced = True
                            break
                    if not replaced:
                        content["parts"].insert(0, masked_prompt_text)
                else:
                    target["content"] = {"content_type": "text", "parts": [masked_prompt_text]}
        if file_id_map:
            data = _replace_file_ids_in_obj(data, file_id_map)
            _attach_missing_real_files(data, site=site, host=host, file_id_map=file_id_map, held=held)
        set_json_request_body(flow, data)
        return True

    if site == "claude":
        data["prompt"] = masked_prompt_text
        if isinstance(data.get("attachments"), list) and held.held_uploads:
            by_name = {hu.file_name: hu.masked_preview for hu in held.held_uploads if hu.masked_preview}
            by_id = {hu.temp_file_id: hu.masked_preview for hu in held.held_uploads if hu.masked_preview}
            for att in data["attachments"]:
                if not isinstance(att, dict):
                    continue
                fid = att.get("file_uuid") or att.get("uuid") or att.get("file_id") or att.get("id")
                fname = att.get("file_name")
                replacement_preview = by_id.get(str(fid or "")) or by_name.get(str(fname or ""))
                if replacement_preview and isinstance(att.get("extracted_content"), str):
                    att["extracted_content"] = replacement_preview
        if file_id_map:
            data = _replace_file_ids_in_obj(data, file_id_map)
            _attach_missing_real_files(data, site=site, host=host, file_id_map=file_id_map, held=held)
        set_json_request_body(flow, data)
        return True

    if "deepseek" in host:
        if "prompt" in data:
            data["prompt"] = masked_prompt_text
        elif isinstance(data.get("messages"), list) and data["messages"]:
            data["messages"][-1]["content"] = masked_prompt_text
        else:
            data["prompt"] = masked_prompt_text
        if file_id_map:
            data = _replace_file_ids_in_obj(data, file_id_map)
            _attach_missing_real_files(data, site=site, host=host, file_id_map=file_id_map, held=held)
        set_json_request_body(flow, data)
        return True

    # Documented APIs (OpenAI, Anthropic, Gemini API)
    if path == "/v1/completions":
        data["prompt"] = masked_prompt_text
    elif path == "/v1/responses":
        inp = data.get("input")
        if isinstance(inp, list) and inp:
            _strip_stateless_consent_history(inp, held_prompt_text=held.prompt_text)
            for item in reversed(inp):
                if isinstance(item, dict) and item.get("role", "user") == "user":
                    item["content"] = masked_prompt_text
                    break
        else:
            data["input"] = masked_prompt_text
    elif host == "generativelanguage.googleapis.com":
        contents = data.get("contents")
        if isinstance(contents, list) and contents:
            _strip_stateless_consent_history(contents, held_prompt_text=held.prompt_text)
            contents[-1]["parts"] = [{"text": masked_prompt_text}]
    else:
        msgs = data.get("messages")
        if isinstance(msgs, list) and msgs:
            _strip_stateless_consent_history(msgs, held_prompt_text=held.prompt_text)
            for item in reversed(msgs):
                if isinstance(item, dict) and item.get("role") == "user":
                    if isinstance(item.get("content"), list):
                        for part in item["content"]:
                            if isinstance(part, dict) and isinstance(part.get("text"), str):
                                part["text"] = masked_prompt_text
                                break
                    else:
                        item["content"] = masked_prompt_text
                    break

    if file_id_map:
        data = _replace_file_ids_in_obj(data, file_id_map)
        _attach_missing_real_files(data, site=site, host=host, file_id_map=file_id_map, held=held)
    set_json_request_body(flow, data)
    return True
