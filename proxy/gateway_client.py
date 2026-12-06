"""Async HTTP client for communicating with the local Prompt Injection Gateway."""

from __future__ import annotations

import asyncio
import json

import httpx

from proxy.models import FilesLinkRequest, ProxyEvent, ScanRequest, ScanResponse


class GatewayError(Exception):
    """Base exception for gateway communication or protocol failures."""


class GatewayUnreachableError(GatewayError):
    """Raised when the gateway cannot be reached, times out, or returns 5xx."""


class GatewayNotReadyError(GatewayUnreachableError):
    """Raised when the gateway is reachable but not ready (HTTP 503)."""


class GatewayClient:
    """Async client calling the frozen Gateway HTTP API (127.0.0.1:8787)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8787",
        token: str = "",
        timeout_s: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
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
        """Close the underlying HTTP connection pool."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def health(self) -> dict[str, object]:
        """Call GET /health and return parsed JSON."""
        try:
            resp = await asyncio.wait_for(self._get_client().get("/health"), timeout=self.timeout_s)
            resp.raise_for_status()
            return resp.json()
        except (httpx.HTTPError, TimeoutError, ValueError) as exc:
            raise GatewayUnreachableError(f"GET /health failed: {exc}") from exc

    async def ready(self) -> dict[str, object]:
        """Call GET /ready and return parsed JSON (with ready=False on HTTP 503)."""
        try:
            resp = await asyncio.wait_for(self._get_client().get("/ready"), timeout=min(self.timeout_s, 5.0))
        except (httpx.HTTPError, TimeoutError) as exc:
            raise GatewayUnreachableError(f"GET /ready failed: {exc}") from exc

        if resp.status_code == 503:
            try:
                data = resp.json()
                if isinstance(data, dict):
                    data.setdefault("ready", False)
                    return data
            except ValueError:
                pass
            return {"ready": False, "status_code": 503}
        if resp.status_code == 404:
            raise GatewayError("GET /ready returned 404 (not implemented)")
        if resp.status_code >= 500:
            raise GatewayUnreachableError(f"GET /ready returned HTTP {resp.status_code}")
        if resp.status_code >= 400:
            raise GatewayError(f"GET /ready rejected ({resp.status_code}): {resp.text}")
        try:
            data = resp.json()
            return data if isinstance(data, dict) else {"ready": bool(data)}
        except ValueError as exc:
            raise GatewayError(f"Invalid JSON from /ready: {exc}") from exc

    async def is_ready(self) -> bool:
        """Return True iff GET /ready succeeds and reports ready=True."""
        try:
            data = await self.ready()
            return bool(data.get("ready", False))
        except GatewayError:
            return False

    async def scan_prompt(self, req: ScanRequest) -> ScanResponse:
        """Call POST /scan with JSON ScanRequest(kind='prompt')."""
        try:
            resp = await asyncio.wait_for(
                self._get_client().post(
                    "/scan",
                    content=req.model_dump_json(),
                    headers={"Content-Type": "application/json"},
                ),
                timeout=self.timeout_s,
            )
        except (httpx.HTTPError, TimeoutError) as exc:
            raise GatewayUnreachableError(f"POST /scan failed: {exc}") from exc

        if resp.status_code == 503:
            raise GatewayNotReadyError(f"POST /scan returned HTTP 503 (gateway not ready): {resp.text}")
        if resp.status_code >= 500:
            raise GatewayUnreachableError(f"POST /scan returned HTTP {resp.status_code}")
        if resp.status_code >= 400:
            raise GatewayError(f"POST /scan rejected ({resp.status_code}): {resp.text}")
        try:
            return ScanResponse.model_validate(resp.json())
        except ValueError as exc:
            raise GatewayError(f"Invalid ScanResponse from /scan: {exc}") from exc

    async def scan_file(self, req: ScanRequest, data: bytes) -> ScanResponse:
        """Call POST /scan/file with multipart parts 'meta' and 'data'."""
        filename = req.file.name if req.file else "upload.bin"
        mime = req.file.mime if req.file else "application/octet-stream"
        files = {
            "meta": (None, req.model_dump_json(), "application/json"),
            "data": (filename, data, mime),
        }
        try:
            resp = await asyncio.wait_for(
                self._get_client().post("/scan/file", files=files),
                timeout=self.timeout_s,
            )
        except (httpx.HTTPError, TimeoutError) as exc:
            raise GatewayUnreachableError(f"POST /scan/file failed: {exc}") from exc

        if resp.status_code == 503:
            raise GatewayNotReadyError(f"POST /scan/file returned HTTP 503 (gateway not ready): {resp.text}")
        if resp.status_code >= 500:
            raise GatewayUnreachableError(f"POST /scan/file returned HTTP {resp.status_code}")
        if resp.status_code >= 400:
            raise GatewayError(f"POST /scan/file rejected ({resp.status_code}): {resp.text}")
        try:
            return ScanResponse.model_validate(resp.json())
        except ValueError as exc:
            raise GatewayError(f"Invalid ScanResponse from /scan/file: {exc}") from exc

    async def link_file(self, request_id: str, sha256: str, file_id: str) -> None:
        """Call POST /files/link after a cleared upload receives its site file_id."""
        payload = FilesLinkRequest(request_id=request_id, sha256=sha256, file_id=file_id)
        try:
            resp = await asyncio.wait_for(
                self._get_client().post(
                    "/files/link",
                    content=payload.model_dump_json(),
                    headers={"Content-Type": "application/json"},
                ),
                timeout=self.timeout_s,
            )
        except (httpx.HTTPError, TimeoutError) as exc:
            raise GatewayUnreachableError(f"POST /files/link failed: {exc}") from exc
        if resp.status_code >= 500:
            raise GatewayUnreachableError(f"POST /files/link returned HTTP {resp.status_code}")
        if resp.status_code >= 400:
            raise GatewayError(f"POST /files/link rejected ({resp.status_code}): {resp.text}")

    async def post_event(self, event: ProxyEvent) -> bool:
        """Best-effort POST /event for proxy-originated events; returns True on 2xx."""
        try:
            resp = await asyncio.wait_for(
                self._get_client().post(
                    "/event",
                    content=json.dumps(event.model_dump()),
                    headers={"Content-Type": "application/json"},
                ),
                timeout=min(self.timeout_s, 2.0),
            )
            return 200 <= resp.status_code < 300
        except (httpx.HTTPError, TimeoutError):
            return False
