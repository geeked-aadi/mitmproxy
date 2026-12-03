"""Integration wrapper for shared.blocklist_client with stub fallback."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from proxy.stubs.blocklist_stub import StubBlockList


@runtime_checkable
class BlockListProtocol(Protocol):
    """Protocol matching shared.blocklist_client.BlockList."""

    def start(self) -> Any: ...
    def is_blocked(self, ip: str) -> Any | None: ...
    def user_for(self, ip: str) -> str | None: ...


def build_blocklist_client(
    url: str,
    key: str,
    users_yaml: str | Path | None,
) -> BlockListProtocol:
    """Instantiate and start shared.blocklist_client.BlockList if available, else StubBlockList."""
    if url and key:
        try:
            from shared.blocklist_client import BlockList  # type: ignore[import-not-found]

            instance = BlockList(url, key, str(users_yaml) if users_yaml else "")
            started = instance.start()
            return started if started is not None and hasattr(started, "is_blocked") else instance
        except ImportError:
            pass
    return StubBlockList(url=url, key=key, users_yaml=users_yaml).start()


def extract_block_reason(info: Any) -> str:
    """Safely extract a reason string from any BlockInfo object or dict."""
    if info is None:
        return ""
    if isinstance(info, dict):
        return str(info.get("reason") or "blocked by administrator")
    return str(getattr(info, "reason", None) or "blocked by administrator")
