"""Ordered registry of per-site adapters."""

from __future__ import annotations

from mitmproxy import http

from proxy.adapters.api import ApiAdapter
from proxy.adapters.base import SiteAdapter
from proxy.adapters.chatgpt import ChatGPTAdapter
from proxy.adapters.claude import ClaudeAdapter
from proxy.adapters.deepseek import DeepSeekAdapter
from proxy.adapters.gemini import GeminiAdapter
from proxy.adapters.kimi import KimiAdapter


class AdapterRegistry:
    """Finds the matching adapter for a request flow in deterministic order."""

    def __init__(self, adapters: list[SiteAdapter] | None = None) -> None:
        self._adapters: list[SiteAdapter] = adapters if adapters is not None else self._default_adapters()

    @staticmethod
    def _default_adapters() -> list[SiteAdapter]:
        return [
            ApiAdapter(),
            ChatGPTAdapter(),
            ClaudeAdapter(),
            GeminiAdapter(),
            DeepSeekAdapter(),
            KimiAdapter(),
        ]

    @property
    def adapters(self) -> list[SiteAdapter]:
        """Return registered adapters in matching order."""
        return list(self._adapters)

    def register(self, adapter: SiteAdapter) -> None:
        """Append an adapter to the registry."""
        self._adapters.append(adapter)

    def match(self, flow: http.HTTPFlow) -> SiteAdapter | None:
        """Return the first adapter whose match(flow) returns True, or None."""
        for adapter in self._adapters:
            if adapter.match(flow):
                return adapter
        return None
