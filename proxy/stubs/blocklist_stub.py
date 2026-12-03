"""In-memory stub implementation of shared/blocklist_client.py for standalone proxy runs and tests."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(slots=True, frozen=True)
class BlockInfo:
    """Block status details returned by BlockList.is_blocked(ip)."""

    ip: str
    reason: str = "blocked by administrator"
    user: str | None = None


class StubBlockList:
    """Stub matching shared.blocklist_client.BlockList contract.

    Contract:
        BlockList(url, key, users_yaml).start()
        is_blocked(ip) -> BlockInfo | None
        user_for(ip) -> str | None
    """

    def __init__(
        self,
        url: str = "",
        key: str = "",
        users_yaml: str | Path | None = None,
    ) -> None:
        self.url = url
        self.key = key
        self.users_yaml = Path(users_yaml) if users_yaml else None
        self._blocked: dict[str, BlockInfo] = {}
        self._users: dict[str, str] = {}
        self._started = False
        self._supabase_up = True

    def start(self) -> StubBlockList:
        """Load users_yaml if present and mark blocklist ready."""
        self._started = True
        self._load_users()
        return self

    def _load_users(self) -> None:
        if self.users_yaml is None or not self.users_yaml.is_file():
            return
        raw: Any = yaml.safe_load(self.users_yaml.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            source = raw.get("users", raw) if isinstance(raw.get("users"), dict) else raw
            for ip, name in source.items():
                if isinstance(name, str):
                    self._users[str(ip).strip()] = name
                elif isinstance(name, dict) and "name" in name:
                    self._users[str(ip).strip()] = str(name["name"])

    def set_supabase_available(self, available: bool) -> None:
        """Simulate Supabase availability for outage resilience tests."""
        self._supabase_up = available

    def sync_blocked(self, blocked_map: dict[str, str]) -> None:
        """Simulate Realtime/poll sync; retains last known list if Supabase is down."""
        if not self._supabase_up:
            return
        self._blocked = {
            ip: BlockInfo(ip=ip, reason=reason, user=self._users.get(ip))
            for ip, reason in blocked_map.items()
        }

    def block(self, ip: str, reason: str = "blocked by administrator") -> None:
        """Block an IP immediately in memory (if Supabase is reachable)."""
        if not self._supabase_up:
            return
        self._blocked[ip] = BlockInfo(ip=ip, reason=reason, user=self._users.get(ip))

    def unblock(self, ip: str) -> None:
        """Unblock an IP in memory (if Supabase is reachable)."""
        if not self._supabase_up:
            return
        self._blocked.pop(ip, None)

    def is_blocked(self, ip: str) -> BlockInfo | None:
        """Return BlockInfo if IP is currently blocked, else None."""
        return self._blocked.get(ip)

    def user_for(self, ip: str) -> str | None:
        """Return mapped user name for IP if present in users.yaml."""
        return self._users.get(ip)
