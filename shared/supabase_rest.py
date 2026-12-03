"""Minimal PostgREST client used by the sync worker and the verifier.

Only the four calls the control plane needs are implemented: bulk upsert, RPC,
select and a health probe. No Supabase SDK is required, which keeps the worker
installable on a server that has only ``httpx``.

The service key is read from the environment by callers and passed in; this module
never logs it. Errors carry the HTTP status and a truncated body so a 4xx from
PostgREST (bad column, RLS denial) is debuggable without dumping the key.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

import httpx

DEFAULT_TIMEOUT_S = 15.0
BODY_PREVIEW = 500


class RestError(RuntimeError):
    """A PostgREST call failed. ``status`` is None for transport errors."""

    def __init__(self, message: str, *, status: int | None = None, body: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.body = body


def _redact(value: str) -> str:
    return value if len(value) <= 8 else f"{value[:4]}…{value[-2:]}"


class RestClient:
    """Thin PostgREST wrapper with an injectable httpx client for tests."""

    def __init__(
        self,
        url: str,
        key: str,
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = url.rstrip("/")
        self.key = key
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout)

    def _headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        headers = {
            "apikey": self.key,
            "Authorization": f"Bearer {self.key}",
            "Content-Type": "application/json",
        }
        if extra:
            headers.update(extra)
        return headers

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            response = self._client.request(
                method,
                f"{self.url}{path}",
                headers=self._headers(kwargs.pop("headers", None)),
                **kwargs,
            )
        except httpx.HTTPError as exc:
            raise RestError(f"{method} {path} failed: {exc}") from exc
        if response.status_code >= 400:
            body = response.text[:BODY_PREVIEW]
            raise RestError(
                f"{method} {path} -> {response.status_code}: {body}",
                status=response.status_code,
                body=body,
            )
        return response

    def upsert(
        self,
        table: str,
        rows: Sequence[Mapping[str, Any]],
        *,
        on_conflict: str | None = None,
    ) -> int:
        """Insert or merge rows. Returns the number of rows sent."""
        if not rows:
            return 0
        params = {}
        if on_conflict:
            params["on_conflict"] = on_conflict
        self._request(
            "POST",
            f"/rest/v1/{table}",
            params=params,
            headers={"Prefer": "resolution=merge-duplicates,return=minimal"},
            content=json.dumps(list(rows), default=str),
        )
        return len(rows)

    def rpc(self, function: str, payload: Mapping[str, Any]) -> Any:
        response = self._request(
            "POST",
            f"/rest/v1/rpc/{function}",
            content=json.dumps(payload, default=str),
        )
        if not response.content:
            return None
        return response.json()

    def select(
        self,
        table: str,
        *,
        columns: str = "*",
        params: Mapping[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        query = {"select": columns}
        if params:
            query.update(params)
        response = self._request("GET", f"/rest/v1/{table}", params=query)
        data = response.json()
        if not isinstance(data, list):
            raise RestError(f"expected a JSON array from {table}, got {type(data).__name__}")
        return data

    def healthy(self) -> bool:
        try:
            self._request("GET", "/rest/v1/", params={"select": "1"})
        except RestError:
            return False
        return True

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> RestClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __repr__(self) -> str:  # never print the key
        return f"RestClient(url={self.url!r}, key={_redact(self.key)!r})"
