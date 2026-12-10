"""Async HTTP clients for DPDP Layer Gateway (:8788) and Prompt Injection Gateway (:8787) file linking."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import time
from typing import Any

import httpx

from proxy.models import FilesLinkRequest, FileMeta, ScanRequest, ScanResponse, SiteName


class DPDPGatewayClient:
    """Async client calling DPDP Layer Gateway (127.0.0.1:8788)."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        timeout_s: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = (base_url or os.getenv("DPDP_GATEWAY_URL", "http://127.0.0.1:8788")).rstrip("/")
        self.token = token if token is not None else (os.getenv("DPDP_GATEWAY_TOKEN") or os.getenv("GATEWAY_TOKEN") or "")
        self.timeout_s = timeout_s
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._cached_enabled: bool = True
        self._cached_mask_mode: str = "MASK"
        self._cache_ts: float = 0.0

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers = {"X-Gateway-Token": self.token} if self.token else {}
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                headers=headers,
                timeout=self.timeout_s,
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def is_enabled(self) -> tuple[bool, str]:
        """Return (dpdp_enabled, mask_mode) with a 2-second TTL cache."""
        now = time.monotonic()
        if now - self._cache_ts < 2.0:
            return self._cached_enabled, self._cached_mask_mode
        try:
            resp = await asyncio.wait_for(self._get_client().get("/dpdp/config"), timeout=2.0)
            if resp.status_code == 200:
                data = resp.json()
                self._cached_enabled = bool(data.get("dpdp_enabled", True))
                self._cached_mask_mode = str(data.get("dpdp_mask_mode", "MASK"))
                self._cache_ts = now
        except Exception:
            pass
        return self._cached_enabled, self._cached_mask_mode

    async def scan_prompt(
        self,
        *,
        request_id: str,
        client_ip: str,
        host: str,
        site: str,
        text: str,
    ) -> dict[str, Any]:
        payload = {
            "request_id": request_id,
            "client_ip": client_ip,
            "host": host,
            "site": site,
            "text": text,
        }
        resp = await asyncio.wait_for(
            self._get_client().post("/dpdp/scan", json=payload),
            timeout=self.timeout_s,
        )
        resp.raise_for_status()
        return resp.json()

    async def scan_file(
        self,
        *,
        request_id: str,
        client_ip: str,
        host: str,
        site: str,
        file_name: str,
        mime: str,
        raw_bytes: bytes,
    ) -> dict[str, Any]:
        meta = json.dumps(
            {
                "request_id": request_id,
                "client_ip": client_ip,
                "host": host,
                "site": site,
                "text": file_name,
            }
        )
        files = {
            "meta": (None, meta, "application/json"),
            "data": (file_name, raw_bytes, mime or "application/octet-stream"),
        }
        resp = await asyncio.wait_for(
            self._get_client().post("/dpdp/scan/file", files=files),
            timeout=max(self.timeout_s, 30.0),
        )
        resp.raise_for_status()
        return resp.json()

    async def mask_prompt(
        self,
        *,
        request_id: str,
        client_ip: str,
        host: str,
        site: str,
        text: str,
    ) -> dict[str, Any]:
        payload = {
            "request_id": request_id,
            "client_ip": client_ip,
            "host": host,
            "site": site,
            "text": text,
        }
        resp = await asyncio.wait_for(
            self._get_client().post("/dpdp/mask", json=payload),
            timeout=self.timeout_s,
        )
        resp.raise_for_status()
        return resp.json()

    async def mask_file(
        self,
        *,
        request_id: str,
        file_name: str,
        mime: str,
        raw_bytes: bytes,
    ) -> tuple[bytes, dict[str, Any]]:
        meta = json.dumps({"request_id": request_id, "file_name": file_name})
        files = {
            "meta": (None, meta, "application/json"),
            "data": (file_name, raw_bytes, mime or "application/octet-stream"),
        }
        resp = await asyncio.wait_for(
            self._get_client().post("/dpdp/mask/file", files=files),
            timeout=max(self.timeout_s, 30.0),
        )
        resp.raise_for_status()
        data = resp.json()
        masked_bytes = base64.b64decode(data["masked_b64"])
        return masked_bytes, data

    async def post_event(self, payload: dict[str, Any]) -> bool:
        try:
            resp = await asyncio.wait_for(
                self._get_client().post("/dpdp/event", json=payload),
                timeout=3.0,
            )
            return 200 <= resp.status_code < 300
        except Exception:
            return False


class PIGatewayFileHelper:
    """Calls existing Prompt Injection Gateway (:8787) /scan/file + /files/link for newly masked files."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        timeout_s: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = (base_url or os.getenv("GATEWAY_URL", "http://127.0.0.1:8787")).rstrip("/")
        self.token = token if token is not None else os.getenv("GATEWAY_TOKEN", "")
        self.timeout_s = timeout_s
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers = {"X-Gateway-Token": self.token} if self.token else {}
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                headers=headers,
                timeout=self.timeout_s,
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def scan_masked_file(
        self,
        *,
        request_id: str,
        client_ip: str,
        host: str,
        site: SiteName,
        file_name: str,
        mime: str,
        masked_bytes: bytes,
    ) -> tuple[ScanResponse, str]:
        """Scan DPDP-masked file bytes in the Prompt Injection Gateway before any upstream upload."""
        sha = hashlib.sha256(masked_bytes).hexdigest()
        req = ScanRequest(
            request_id=request_id,
            kind="file",
            client_ip=client_ip,
            host=host,
            site=site,
            file=FileMeta(name=file_name, mime=mime, size=len(masked_bytes), sha256=sha),
        )
        files = {
            "meta": (None, req.model_dump_json(), "application/json"),
            "data": (file_name, masked_bytes, mime or "application/octet-stream"),
        }
        scan_resp = await asyncio.wait_for(
            self._get_client().post("/scan/file", files=files),
            timeout=self.timeout_s,
        )
        scan_resp.raise_for_status()
        return ScanResponse.model_validate(scan_resp.json()), sha

    async def link_masked_file(
        self,
        *,
        request_id: str,
        sha256: str,
        real_file_id: str,
    ) -> None:
        """Link a PI-cleared masked file SHA-256 to its upstream file_id."""
        if not real_file_id:
            return
        link = FilesLinkRequest(request_id=request_id, sha256=sha256, file_id=real_file_id)
        link_resp = await asyncio.wait_for(
            self._get_client().post(
                "/files/link",
                content=link.model_dump_json(),
                headers={"Content-Type": "application/json"},
            ),
            timeout=self.timeout_s,
        )
        link_resp.raise_for_status()

    async def scan_and_link_masked_file(
        self,
        *,
        request_id: str,
        client_ip: str,
        host: str,
        site: SiteName,
        file_name: str,
        mime: str,
        masked_bytes: bytes,
        real_file_id: str,
    ) -> ScanResponse:
        parsed, sha = await self.scan_masked_file(
            request_id=request_id,
            client_ip=client_ip,
            host=host,
            site=site,
            file_name=file_name,
            mime=mime,
            masked_bytes=masked_bytes,
        )
        if parsed.action in ("forward", "warn_forward") and real_file_id:
            await self.link_masked_file(
                request_id=request_id,
                sha256=sha,
                real_file_id=real_file_id,
            )
        return parsed
